from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class AlertKind(StrEnum):
    RULE_ALERT = "rule-alert"
    DETECTION = "detection"


@dataclass(frozen=True)
class TraceEvent:
    timestamp: float | None
    description: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Indicator:
    signal: str
    score: float | int | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Alert:
    alert_id: str
    kind: AlertKind
    timestamp: float | None
    uc: str
    priority: str
    source_ip: str | None = None
    destination_ip: str | None = None
    asset_id: str | None = None
    rule_id: str | None = None
    rule_description: str | None = None
    verdict: str | None = None
    rule_type: str | None = None
    trace: tuple[TraceEvent, ...] = ()
    label: str | None = None
    mitre: tuple[str, ...] = ()
    confidence: float | None = None
    indicators: tuple[Indicator, ...] = ()
    related_alert_ids: tuple[str, ...] = ()
    model: dict[str, Any] = field(default_factory=dict)
    event_source: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EvidenceItem:
    evidence_id: str
    evidence_type: str
    ref: str
    summary: str
    timestamp: float | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    rule_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.evidence_id,
            "type": self.evidence_type,
            "ref": self.ref,
            "summary": self.summary,
        }
        if self.timestamp is not None:
            data["timestamp"] = self.timestamp
        if self.attributes:
            data["attributes"] = self.attributes
        if self.rule_id is not None:
            data["ruleId"] = self.rule_id
        return data


@dataclass(frozen=True)
class EvidenceBundle:
    items: tuple[EvidenceItem, ...]
    related_alert_ids: tuple[str, ...]


@dataclass(frozen=True)
class RootCause:
    event: str | None
    confidence: float | None
    method: str
    label: str
    summary: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "event": self.event,
            "confidence": self.confidence,
            "method": self.method,
            "label": self.label,
            "summary": self.summary,
        }
