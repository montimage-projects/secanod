"""Timestamp helpers."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_from_epoch(value: float) -> datetime:
    return datetime.fromtimestamp(value, tz=UTC)


def format_z(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
