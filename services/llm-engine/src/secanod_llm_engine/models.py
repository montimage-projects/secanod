"""Shared data models for the POC engine."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SignalType = Literal[
    "network_flow",
    "application_behavior",
    "rule_alert",
    "authentication_log",
    "system_metric",
    "sensor_data",
]


class NormalizedEvent(BaseModel):
    """Common event schema used inside the engine.

    ``label`` is benchmark ground truth only. It is never serialised into LLM
    prompts or detection outputs.
    """

    model_config = ConfigDict(frozen=True)

    event_id: str
    uc: str
    timestamp: datetime
    entity_ip: str
    signal_type: SignalType
    source_type: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    label: str | None = None
    dataset_classification: str = "public"
    coverage_start: datetime | None = Field(default=None, exclude=True)
    coverage_end: datetime | None = Field(default=None, exclude=True)


class EventWindow(BaseModel):
    """A reproducible time window for one entity."""

    model_config = ConfigDict(frozen=True)

    uc: str
    entity_ip: str
    start: datetime
    end: datetime
    events: tuple[NormalizedEvent, ...]

    @property
    def key(self) -> str:
        return f"{self.uc}|{self.entity_ip}|{self.start.isoformat()}|{self.end.isoformat()}"


class T1Indicator(BaseModel):
    """One independent T1 indicator in a window."""

    model_config = ConfigDict(frozen=True)

    signal: str
    score: float = Field(ge=0, le=1)
    source_event_id: str
    detector: str


class LLMAssessment(BaseModel):
    """Structured T2 output expected from the reasoning endpoint."""

    model_config = ConfigDict(frozen=True)

    label: str = Field(min_length=1)
    mitre: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0, le=1)
