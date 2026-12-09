"""Shared numeric feature extraction for statistical detectors."""

from __future__ import annotations

import math

from secanod_llm_engine.models import NormalizedEvent

EXCLUDED_FEATURES = {
    "report_timestamp",
    "src_port",
    "dst_port",
    "server_port",
    "client_port",
    "rule_id",
}


def finite_float(value: object) -> float | None:
    """Return a finite float for numeric input, or ``None`` when unsafe."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        converted = float(value)
    except (OverflowError, TypeError, ValueError):
        return None
    return converted if math.isfinite(converted) else None


def numeric_features(event: NormalizedEvent) -> dict[str, float]:
    result: dict[str, float] = {}
    for key, value in event.attributes.items():
        if key in EXCLUDED_FEATURES:
            continue
        converted = finite_float(value)
        if converted is not None:
            result[key] = converted
    return result
