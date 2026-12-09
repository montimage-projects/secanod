"""Typed records used by the API, ingest worker and storage layer."""

from datetime import datetime
from math import isfinite
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ContractError(ValueError):
    """A message or API body does not follow the documented contract."""


DATA_CLASSES = ("public", "internal", "sensitive")


def validate_data_class(value: object, field: str = "dataClass") -> str:
    if not isinstance(value, str) or value not in DATA_CLASSES:
        raise ContractError(f"{field} must be public, internal or sensitive")
    return value


class AlertRecord(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    stix_id: str = Field(alias="stixId")
    timestamp: datetime
    rule_id: str = Field(alias="ruleId")
    priority: str
    src: str | None = None
    dst: str | None = None
    uc: str
    data_class: str = Field(alias="dataClass")
    bundle: dict[str, Any]


class DetectionRecord(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    event_id: str = Field(alias="eventId")
    detection_id: str = Field(alias="detectionId")
    timestamp: datetime
    label: str
    confidence: float
    entity: str
    uc: str
    data_class: str = Field(alias="dataClass")
    payload: dict[str, Any]


class FeedbackRecord(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    feedback_id: str = Field(alias="feedbackId")
    timestamp: datetime
    type: str
    alert_id: str | None = Field(default=None, alias="alertId")
    rule_id: str | None = Field(default=None, alias="ruleId")
    uc: str
    data_class: str = Field(alias="dataClass")
    reason: str | None = None
    evidence_ref: str | None = Field(default=None, alias="evidenceRef")
    payload: dict[str, Any]


class BaselineWriteRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    uc: str | None = None
    data_class: Literal["public", "internal", "sensitive"] | None = Field(default=None, alias="dataClass")
    version: int | None = Field(default=None, gt=0)
    status: Literal["training", "active", "retired"]
    version_time: datetime = Field(alias="versionTime")
    parameters: dict[str, Any]
    rare_events: list[dict[str, Any]] | None = Field(default=None, alias="rareEvents")

    @model_validator(mode="after")
    def lifecycle_parameters_are_present(self):
        lifecycle = self.parameters.get("lifecycle")
        if not isinstance(lifecycle, dict):
            raise ValueError("parameters.lifecycle must be an object")
        period = lifecycle.get("initialTrainingPeriodSeconds")
        if (
            isinstance(period, bool)
            or not isinstance(period, int | float)
            or not isfinite(period)
            or period <= 0
        ):
            raise ValueError("parameters.lifecycle.initialTrainingPeriodSeconds must be a positive number")
        return self


class BaselineRecord(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    entity: str
    signal: str
    uc: str
    data_class: str = Field(alias="dataClass")
    version: int
    status: Literal["training", "active", "retired"]
    version_time: datetime = Field(alias="versionTime")
    parameters: dict[str, Any]
    rare_events: list[dict[str, Any]] = Field(default_factory=list, alias="rareEvents")


class WindowItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    signal: str
    window_start: datetime = Field(alias="windowStart")
    window_end: datetime = Field(alias="windowEnd")
    features: dict[str, Any]
    event_id: str | None = Field(default=None, alias="eventId")


class WindowWriteRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    uc: str | None = None
    data_class: str | None = Field(default=None, alias="dataClass")
    windows: list[WindowItem] = Field(min_length=1)

    @model_validator(mode="before")
    @classmethod
    def reject_null_data_class(cls, value):
        if isinstance(value, dict) and (
            ("dataClass" in value and value["dataClass"] is None)
            or ("data_class" in value and value["data_class"] is None)
        ):
            raise ContractError("dataClass must be public, internal or sensitive")
        return value

    @field_validator("data_class")
    @classmethod
    def valid_data_class(cls, value: str | None) -> str | None:
        if value is None:
            return value
        return validate_data_class(value)


class WindowSnapshot(WindowItem):
    uc: str
    data_class: str = Field(alias="dataClass")


class TrainingExportRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    dataset_version: str = Field(
        default="feedback-v1",
        alias="datasetVersion",
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$",
    )
    uc: str | None = None
    from_time: datetime | None = Field(default=None, alias="from")
    to_time: datetime | None = Field(default=None, alias="to")
    limit: int | None = Field(default=None, gt=0)
