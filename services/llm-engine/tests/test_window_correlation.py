from datetime import UTC, datetime, timedelta

import pytest

from secanod_llm_engine.detection.correlation import correlated
from secanod_llm_engine.models import NormalizedEvent, T1Indicator
from secanod_llm_engine.windowing import windows_for_events


def event(event_id, seconds, signal="network_flow", ip="10.0.0.1"):
    return NormalizedEvent(
        event_id=event_id,
        uc="UC5",
        timestamp=datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds),
        entity_ip=ip,
        signal_type=signal,
        source_type="test",
        attributes={"x": 1.0},
    )


def test_sliding_windows_are_aligned_deterministic_and_include_events():
    events = [event("b", 5), event("a", 1)]
    first = windows_for_events(events, 10, 10)
    second = windows_for_events(list(reversed(events)), 10, 10)
    assert first == second
    assert len(first) == 1
    assert first[0].start.timestamp() % 10 == 0
    assert [item.event_id for item in first[0].events] == ["a", "b"]


def test_overlapping_window_membership():
    windows = windows_for_events([event("x", 5)], 10, 5)
    assert len(windows) == 2


def test_coverage_interval_corroborates_existing_windows_without_expanding_them():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    trigger = event("event", 95.5)
    telemetry = event("session", 109.9)
    telemetry = telemetry.model_copy(
        update={
            "coverage_start": start,
            "coverage_end": start + timedelta(seconds=109.9),
        }
    )

    first = windows_for_events([telemetry, trigger], 10, 10)
    second = windows_for_events([trigger, telemetry], 10, 10)

    assert first == second
    assert len(first) == 2
    burst = next(window for window in first if window.start == start + timedelta(seconds=90))
    assert [item.event_id for item in burst.events] == ["event", "session"]
    report_time = next(window for window in first if window.start == start + timedelta(seconds=100))
    assert [item.event_id for item in report_time.events] == ["session"]
    assert all(window.start >= start + timedelta(seconds=90) for window in first)


def test_coverage_near_datetime_minimum_does_not_underflow():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    trigger = event("event", 95.5)
    telemetry = event("session", 109.9)
    telemetry = telemetry.model_copy(
        update={
            "coverage_start": datetime.min.replace(tzinfo=UTC) + timedelta(seconds=1),
            "coverage_end": start + timedelta(seconds=109.9),
        }
    )

    windows = windows_for_events([telemetry, trigger], 10, 10)

    burst = next(window for window in windows if window.start == start + timedelta(seconds=90))
    assert [item.event_id for item in burst.events] == ["event", "session"]


def test_correlation_requires_two_independent_indicator_types():
    one = [T1Indicator(signal="network_flow", score=0.9, source_event_id="1", detector="test")]
    two = one + [
        T1Indicator(signal="application_behavior", score=0.8, source_event_id="2", detector="test")
    ]
    assert correlated(one, 2) == []
    assert len(correlated(two, 2)) == 2


def test_windows_are_split_per_entity():
    windows = windows_for_events(
        [event("a", 1, ip="10.0.0.1"), event("b", 2, ip="10.0.0.2")], 10, 10
    )
    assert [window.entity_ip for window in windows] == ["10.0.0.1", "10.0.0.2"]


def test_event_joins_every_window_that_contains_it_when_window_not_multiple_of_step():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    windows = windows_for_events([event("a", 0), event("b", 9)], 10, 4)
    first = next(window for window in windows if window.start == start)
    assert [item.event_id for item in first.events] == ["a", "b"]


@pytest.mark.parametrize(
    ("window_seconds", "step_seconds", "event_second", "expected_starts"),
    [
        (10, 4, 9, [0, 4, 8]),
        (10, 4, 10, [4, 8]),
        (10, 6, 9, [0, 6]),
        (4, 10, 1, [0]),
    ],
)
def test_event_window_membership_follows_containment_for_non_multiple_steps(
    window_seconds, step_seconds, event_second, expected_starts
):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    windows = windows_for_events([event("x", event_second)], window_seconds, step_seconds)
    starts = [int((window.start - start).total_seconds()) for window in windows]
    assert starts == expected_starts


def test_correlation_keeps_strongest_indicator_per_signal_with_stable_tie_break():
    indicators = [
        T1Indicator(signal="network_flow", score=0.5, source_event_id="1", detector="t"),
        T1Indicator(signal="network_flow", score=0.9, source_event_id="2", detector="t"),
        T1Indicator(signal="network_flow", score=0.9, source_event_id="3", detector="t"),
        T1Indicator(signal="network_flow", score=0.1, source_event_id="9", detector="t"),
        T1Indicator(signal="application_behavior", score=0.7, source_event_id="4", detector="t"),
    ]
    selected = correlated(indicators, 2)
    assert [(item.signal, item.source_event_id) for item in selected] == [
        ("application_behavior", "4"),
        ("network_flow", "3"),
    ]
    assert correlated(indicators, 3) == []
