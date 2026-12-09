"""Reproducible sliding windows per entity."""

from __future__ import annotations

from bisect import bisect_right
from datetime import UTC, datetime, timedelta

from secanod_llm_engine.models import EventWindow, NormalizedEvent

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def windows_for_events(
    events: list[NormalizedEvent], window_seconds: int, step_seconds: int
) -> list[EventWindow]:
    """Assign point events to all step-aligned windows containing them.

    Events with coverage metadata also corroborate already-created same-entity
    windows intersecting that coverage interval. Coverage never creates
    additional windows: long-lived telemetry must not multiply retained state,
    and a coverage-only window carries no independent triggering evidence.
    Sorting is deterministic, so a replay produces byte-for-byte identical
    window boundaries and event order.
    """
    grouped: dict[tuple[str, str, datetime, datetime], list[NormalizedEvent]] = {}
    window_delta = timedelta(seconds=window_seconds)
    step_delta = timedelta(seconds=step_seconds)
    span_steps = max(1, (window_seconds + step_seconds - 1) // step_seconds)
    ordered = sorted(events, key=lambda item: (item.timestamp, item.event_id))
    for event in ordered:
        timestamp = event.timestamp.astimezone(UTC)
        elapsed = timestamp - EPOCH
        steps = int(elapsed / step_delta)
        # An event can belong to several overlapping windows. The oldest start
        # is the latest step before timestamp minus one window.
        first_step = steps - span_steps + 1
        for step in range(max(0, first_step), steps + 1):
            start = EPOCH + step * step_delta
            end = start + window_delta
            if start <= timestamp < end:
                grouped.setdefault((event.uc, event.entity_ip, start, end), []).append(event)

    windows_by_entity: dict[tuple[str, str], list[tuple[str, str, datetime, datetime]]] = {}
    for key in grouped:
        windows_by_entity.setdefault((key[0], key[1]), []).append(key)
    windows_by_entity = {
        entity: sorted(keys, key=lambda key: (key[2], key[3]))
        for entity, keys in windows_by_entity.items()
    }
    starts_by_entity = {
        entity: [key[2] for key in keys] for entity, keys in windows_by_entity.items()
    }
    member_ids = {key: {member.event_id for member in members} for key, members in grouped.items()}

    for event in ordered:
        if event.coverage_start is None and event.coverage_end is None:
            continue
        coverage_start = (event.coverage_start or event.timestamp).astimezone(UTC)
        coverage_end = (event.coverage_end or event.timestamp).astimezone(UTC)
        if coverage_end < coverage_start:
            continue
        entity_key = (event.uc, event.entity_ip)
        keys = windows_by_entity.get(entity_key, [])
        starts = starts_by_entity.get(entity_key, [])
        try:
            lower_bound = coverage_start - window_delta
        except OverflowError:
            lower_bound = datetime.min.replace(tzinfo=UTC)
        lower = bisect_right(starts, lower_bound)
        upper = bisect_right(starts, coverage_end)
        for key in keys[lower:upper]:
            members = grouped[key]
            if event.event_id not in member_ids[key]:
                members.append(event)
                member_ids[key].add(event.event_id)

    for members in grouped.values():
        members.sort(key=lambda item: (item.timestamp, item.event_id))

    windows = [
        EventWindow(uc=key[0], entity_ip=key[1], start=key[2], end=key[3], events=tuple(value))
        for key, value in grouped.items()
    ]
    return sorted(windows, key=lambda item: (item.start, item.end, item.entity_ip, item.uc))
