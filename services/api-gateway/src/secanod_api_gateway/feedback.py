"""Validation, envelope construction and publication for operator feedback."""

from __future__ import annotations

import asyncio
import json
import uuid
from contextlib import suppress
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from secanod_api_gateway.config import GatewayConfig
from secanod_api_gateway.kafka import create_producer

FEEDBACK_TOPIC = "secanod.int.feedback"
FEEDBACK_EVENT_TYPE = "AlertFeedbackSubmitted"
FEEDBACK_EVENT_SOURCE = "secanod.gateway"
FEEDBACK_SPEC_VERSION = "1.0"
DATA_CLASSES = {"public", "internal", "sensitive"}

FEEDBACK_SHORT_TEXT_MAX_LENGTH = 128
FEEDBACK_IDENTIFIER_MAX_LENGTH = 256
FEEDBACK_EVIDENCE_REF_MAX_LENGTH = 1024
FEEDBACK_REASON_MAX_LENGTH = 4000

ShortText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=FEEDBACK_SHORT_TEXT_MAX_LENGTH,
    ),
]
IdentifierText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=FEEDBACK_IDENTIFIER_MAX_LENGTH,
    ),
]
EvidenceRefText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=FEEDBACK_EVIDENCE_REF_MAX_LENGTH,
    ),
]
ReasonText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=FEEDBACK_REASON_MAX_LENGTH,
    ),
]


class FeedbackInputError(ValueError):
    pass


class FeedbackPublishError(RuntimeError):
    pass


class FeedbackWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start: datetime
    end: datetime

    @field_validator("start", "end")
    @classmethod
    def naive_means_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value

    @model_validator(mode="after")
    def end_not_before_start(self) -> FeedbackWindow:
        if self.end < self.start:
            raise ValueError("feedback window end must not precede its start")
        return self


class FeedbackEntity(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: IdentifierText | None = None
    assetId: IdentifierText | None = None

    @model_validator(mode="after")
    def has_identifier(self) -> FeedbackEntity:
        if self.ip is None and self.assetId is None:
            raise ValueError("feedback entity requires ip or assetId")
        return self


class FeedbackExpected(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ruleId: ShortText | None = None
    mitre: ShortText | None = None

    @model_validator(mode="after")
    def has_expectation(self) -> FeedbackExpected:
        if self.ruleId is None and self.mitre is None:
            raise ValueError("feedback expected requires ruleId or mitre")
        return self


class AlertFeedback(BaseModel):
    """Operator feedback fields defined by GW-FR-08."""

    model_config = ConfigDict(extra="forbid")

    feedbackId: ShortText | None = None
    uc: ShortText | None = None
    type: Literal["false_positive", "false_negative"]
    alertId: IdentifierText | None = None
    window: FeedbackWindow | None = None
    entity: FeedbackEntity | None = None
    expected: FeedbackExpected | None = None
    reason: ReasonText | None = None
    evidenceRef: EvidenceRefText | None = None
    operator: ShortText | None = None
    dataClass: Literal["public", "internal", "sensitive"] | None = None

    @model_validator(mode="after")
    def required_for_type(self) -> AlertFeedback:
        if self.type == "false_positive":
            missing = [name for name in ("alertId", "reason") if getattr(self, name) is None]
            if missing:
                raise ValueError(f"false-positive feedback requires {', '.join(missing)}")
        if self.type == "false_negative":
            missing = [
                name
                for name in ("window", "entity", "expected", "evidenceRef")
                if getattr(self, name) is None
            ]
            if missing:
                raise ValueError(f"false-negative feedback requires {', '.join(missing)}")
        return self


class FeedbackSummaryCounts(BaseModel):
    falsePositive: int = Field(ge=0)
    falseNegative: int = Field(ge=0)
    total: int = Field(ge=0)

    @model_validator(mode="after")
    def total_matches_type_counts(self) -> FeedbackSummaryCounts:
        if self.total != self.falsePositive + self.falseNegative:
            raise ValueError("feedback summary total must equal falsePositive plus falseNegative")
        return self


class FeedbackSummaryItem(BaseModel):
    feedbackId: str
    timestamp: datetime
    type: Literal["false_positive", "false_negative"]
    alertId: str | None = None
    ruleId: str | None = None
    uc: str
    dataClass: Literal["public", "internal", "sensitive"]
    reason: str | None = None
    evidenceRef: str | None = None
    payload: dict[str, Any]


class FeedbackSummaryResponse(BaseModel):
    ruleId: str
    counts: FeedbackSummaryCounts
    items: list[FeedbackSummaryItem]
    count: int = Field(ge=0)

    @model_validator(mode="after")
    def count_and_items_match_requested_rule(self) -> FeedbackSummaryResponse:
        if self.count != len(self.items):
            raise ValueError("feedback summary count must equal the number of returned items")
        if any(item.ruleId != self.ruleId for item in self.items):
            raise ValueError("feedback summary items must belong to the requested rule")
        return self


def validate_feedback_summary(data: Any, rule_id: str) -> str | None:
    """Return a contract error for an Event Store rule-feedback summary, or None."""

    if not isinstance(data, dict):
        return "event store rule feedback response must be an object"
    try:
        summary = FeedbackSummaryResponse.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ())) or "summary"
        return (
            f"event store rule feedback response invalid at {location}: {first.get('msg', 'invalid value')}"
        )
    if summary.ruleId != rule_id:
        return "event store rule feedback response ruleId does not match the requested rule"
    return None


def utc_timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_feedback_envelope(feedback: AlertFeedback, uc: str) -> dict[str, Any]:
    if feedback.uc is not None and feedback.uc != uc:
        raise FeedbackInputError(f"feedback uc must match the gateway uc ({uc})")
    payload = feedback.model_dump(mode="json", exclude_none=True)
    payload["feedbackId"] = feedback.feedbackId or f"fb-{uuid.uuid4()}"
    payload["uc"] = uc
    return {
        "eventId": str(uuid.uuid4()),
        "eventType": FEEDBACK_EVENT_TYPE,
        "eventSource": FEEDBACK_EVENT_SOURCE,
        "timestamp": utc_timestamp(),
        "specVersion": FEEDBACK_SPEC_VERSION,
        "payload": payload,
    }


def _iso_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _nonempty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate_feedback_envelope(envelope: dict[str, Any]) -> str | None:
    """Return a contract error for an AlertFeedbackSubmitted envelope, or None."""

    missing = {"eventId", "eventType", "eventSource", "timestamp", "specVersion", "payload"} - set(envelope)
    if missing:
        return f"feedback envelope missing keys: {', '.join(sorted(missing))}"
    if envelope["eventType"] != FEEDBACK_EVENT_TYPE:
        return f"feedback eventType must be {FEEDBACK_EVENT_TYPE}"
    if not _nonempty_text(envelope.get("eventId")):
        return "feedback eventId must be a non-empty string"
    if not _nonempty_text(envelope.get("eventSource")):
        return "feedback eventSource must be a non-empty string"
    if envelope.get("specVersion") != FEEDBACK_SPEC_VERSION:
        return f"feedback specVersion must be {FEEDBACK_SPEC_VERSION}"
    if _iso_datetime(envelope.get("timestamp")) is None:
        return "feedback timestamp is missing or not an ISO timestamp"
    payload = envelope["payload"]
    if not isinstance(payload, dict):
        return "feedback payload must be an object"
    missing_payload = {"feedbackId", "uc", "type"} - set(payload)
    if missing_payload:
        return f"feedback payload missing keys: {', '.join(sorted(missing_payload))}"
    for key in ("feedbackId", "uc"):
        if not _nonempty_text(payload.get(key)):
            return f"feedback {key} must be a non-empty string"

    feedback_type = payload["type"]
    if feedback_type not in {"false_positive", "false_negative"}:
        return "feedback type must be false_positive or false_negative"
    if feedback_type == "false_positive":
        for key in ("alertId", "reason"):
            if not _nonempty_text(payload.get(key)):
                return f"false-positive feedback requires a non-empty {key}"
    else:
        window = payload.get("window")
        if not isinstance(window, dict):
            return "false-negative feedback requires a window object"
        start = _iso_datetime(window.get("start"))
        end = _iso_datetime(window.get("end"))
        if start is None:
            return "feedback window start is missing or not an ISO timestamp"
        if end is None:
            return "feedback window end is missing or not an ISO timestamp"
        if end < start:
            return "feedback window end must not precede its start"
        if not payload.get("entity"):
            return "false-negative feedback requires an entity"
        expected = payload.get("expected")
        if not isinstance(expected, dict) or not (expected.get("ruleId") or expected.get("mitre")):
            return "false-negative feedback requires expected ruleId or mitre"
        if not _nonempty_text(payload.get("evidenceRef")):
            return "false-negative feedback requires a non-empty evidenceRef"

    expected_value = payload.get("expected")
    if expected_value is not None and not isinstance(expected_value, dict):
        return "feedback expected must be an object"
    if isinstance(expected_value, dict):
        rule_id = expected_value.get("ruleId")
        if rule_id is not None and not _nonempty_text(rule_id):
            return "feedback expected ruleId must be a non-empty string"
        if "mitre" in expected_value and not isinstance(expected_value["mitre"], str):
            return "feedback expected mitre must be a string"
    data_class = payload.get("dataClass")
    if data_class is not None and data_class not in DATA_CLASSES:
        return "feedback dataClass must be public, internal or sensitive"
    for key in ("reason", "evidenceRef", "operator"):
        if payload.get(key) is not None and not isinstance(payload[key], str):
            return f"feedback {key} must be a string"
    return None


class FeedbackPublisher:
    """Small reusable Kafka publisher for operator feedback envelopes."""

    def __init__(self, config: GatewayConfig):
        self.config = config
        self._producer = None
        self._start_task: asyncio.Task | None = None
        self._lock = asyncio.Lock()
        self._closed = False

    async def _start_producer(self, producer):
        adopted = False
        try:
            await producer.start()
            async with self._lock:
                if not self._closed:
                    self._producer = producer
                    self._start_task = None
                    adopted = True
            if not adopted:
                raise FeedbackPublishError("feedback publisher is closed")
            return producer
        finally:
            if not adopted:
                with suppress(Exception, asyncio.CancelledError):
                    await producer.stop()

    async def _ensure_producer(self):
        if self._closed:
            raise FeedbackPublishError("feedback publisher is closed")
        if self._producer is not None:
            return self._producer
        async with self._lock:
            if self._closed:
                raise FeedbackPublishError("feedback publisher is closed")
            if self._producer is not None:
                return self._producer
            if self._start_task is None:
                try:
                    producer = create_producer(self.config)
                except Exception as exc:
                    raise FeedbackPublishError("feedback publisher unavailable") from exc
                self._start_task = asyncio.create_task(
                    self._start_producer(producer), name="feedback-producer-start"
                )
            start_task = self._start_task
        try:
            return await asyncio.shield(start_task)
        except FeedbackPublishError:
            raise
        except Exception as exc:
            async with self._lock:
                if self._start_task is start_task:
                    self._start_task = None
            raise FeedbackPublishError("feedback publisher unavailable") from exc

    async def publish(self, envelope: dict[str, Any]) -> None:
        payload = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        producer = await self._ensure_producer()
        try:
            await producer.send_and_wait(FEEDBACK_TOPIC, payload)
        except Exception as exc:
            await self._reset_producer(producer)
            raise FeedbackPublishError("feedback publication unavailable") from exc

    async def _reset_producer(self, producer) -> None:
        async with self._lock:
            current = self._producer is producer
            if current:
                self._producer = None
        if current:
            with suppress(Exception):
                await producer.stop()

    async def close(self) -> None:
        async with self._lock:
            self._closed = True
            producer = self._producer
            start_task = self._start_task
            self._producer = None
            self._start_task = None
        if start_task is not None and not start_task.done():
            start_task.cancel()
            with suppress(asyncio.CancelledError):
                await start_task
        if producer is not None:
            with suppress(Exception):
                await producer.stop()
