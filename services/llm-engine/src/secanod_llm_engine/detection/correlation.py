"""Correlation gate implementing secAnoD-01 AC3."""

from __future__ import annotations

from secanod_llm_engine.models import T1Indicator


def correlated(indicators: list[T1Indicator], minimum: int) -> list[T1Indicator]:
    """Return the agreeing independent indicators, or an empty list."""
    by_signal: dict[str, T1Indicator] = {}
    for indicator in indicators:
        previous = by_signal.get(indicator.signal)
        if previous is None or (indicator.score, indicator.source_event_id) > (
            previous.score,
            previous.source_event_id,
        ):
            by_signal[indicator.signal] = indicator
    selected = sorted(by_signal.values(), key=lambda item: item.signal)
    return selected if len(selected) >= minimum else []
