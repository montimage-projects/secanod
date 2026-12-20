"""Unit checks for the synthetic-events Kafka producer flush contract.

publish() must not report messages as produced when they are still queued
after producer.flush(15) returns — a timed-out flush leaves them undelivered
while the manifest would otherwise count them (issue #5 review finding F1).
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

SYNTHETIC_DIR = Path(__file__).parents[1] / "synthetic-events"


@pytest.fixture(scope="module")
def producer_module():
    sys.path.insert(0, str(SYNTHETIC_DIR))
    try:
        path = SYNTHETIC_DIR / "produce.py"
        spec = importlib.util.spec_from_file_location("synthetic_events_produce", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(SYNTHETIC_DIR))


def _envelope(producer_module, index: int = 0) -> dict:
    return producer_module.envelope(
        producer_module.event_report(producer_module.BASE_EPOCH + index)
    )


class _FakeProducer:
    """Stand-in for confluent_kafka.Producer with scripted flush/delivery."""

    def __init__(self, _config, flush_remaining: int = 0, delivery_error=None):
        self._flush_remaining = flush_remaining
        self._delivery_error = delivery_error
        self.produced = 0

    def produce(self, _topic, key=None, value=None, on_delivery=None):
        self.produced += 1
        if on_delivery is not None and self._delivery_error is not None:
            on_delivery(self._delivery_error, None)

    def flush(self, _timeout):
        return self._flush_remaining


def test_publish_raises_when_flush_leaves_messages_queued(producer_module, monkeypatch):
    fake = _FakeProducer({}, flush_remaining=2)
    monkeypatch.setattr(producer_module, "Producer", lambda _config: fake)
    with pytest.raises(RuntimeError, match="still queued"):
        producer_module.publish(
            [_envelope(producer_module, i) for i in range(3)], "broker:9092", "secanod.int.events"
        )
    assert fake.produced == 3


def test_publish_returns_when_flush_drains_queue(producer_module, monkeypatch):
    fake = _FakeProducer({}, flush_remaining=0)
    monkeypatch.setattr(producer_module, "Producer", lambda _config: fake)
    producer_module.publish(
        [_envelope(producer_module, i) for i in range(2)], "broker:9092", "secanod.int.events"
    )
    assert fake.produced == 2


def test_publish_raises_on_delivery_error(producer_module, monkeypatch):
    class _Err:
        def __str__(self):
            return "broker transport failure"

    fake = _FakeProducer({}, flush_remaining=0, delivery_error=_Err())
    monkeypatch.setattr(producer_module, "Producer", lambda _config: fake)
    with pytest.raises(RuntimeError, match="Kafka delivery failed"):
        producer_module.publish([_envelope(producer_module)], "broker:9092", "secanod.int.events")
