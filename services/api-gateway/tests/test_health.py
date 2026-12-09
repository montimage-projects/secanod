import asyncio
import json
import logging

import pytest
from aiokafka.errors import KafkaConnectionError

from secanod_api_gateway import health as health_module
from secanod_api_gateway.health import HealthPublisher, heartbeat_message
from tests.conftest import FakeProducer, make_config, shrink_retry_backoff


def test_health_heartbeat_uses_envelope_and_required_payload():
    config = make_config()
    message = heartbeat_message(config)
    assert message["eventType"] == "ApiGatewayHealth"
    assert message["eventSource"] == "secanod.api-gateway"
    assert message["specVersion"] == "1.0"
    assert message["eventId"]
    assert message["timestamp"].endswith("Z")
    payload = message["payload"]
    assert payload["uc"] == "UC5"
    assert payload["version"]
    assert payload["enabledSources"] == ["rule-alerts"]
    assert payload["ruleSetId"] == "test-rules"


RUN_TIMEOUT = 2.0


def install_producers(monkeypatch, *producers_or_errors):
    """Patch create_producer to hand out the given fakes (or raise the given errors) in order."""

    queue = list(producers_or_errors)
    calls = []

    def create_producer(config):
        calls.append(config)
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(health_module, "create_producer", create_producer)
    return calls


def stop_after(publisher: HealthPublisher, sends: int):
    async def on_send(producer: FakeProducer) -> None:
        if len(producer.sent) >= sends:
            await publisher.stop()

    return on_send


async def test_health_publisher_sends_compact_json_heartbeat_to_health_topic(monkeypatch):
    publisher = HealthPublisher(make_config())
    producer = FakeProducer()
    producer.on_send = stop_after(publisher, 1)
    install_producers(monkeypatch, producer)

    await asyncio.wait_for(publisher.run(), RUN_TIMEOUT)

    [(topic, value)] = producer.sent
    assert topic == "UC5.SECANOD.health"
    message = json.loads(value)
    assert value == json.dumps(message, separators=(",", ":")).encode("utf-8")
    assert message["eventType"] == "ApiGatewayHealth"
    assert message["payload"]["status"] == "up"
    assert producer.started and producer.stopped


async def test_health_publisher_repeats_every_interval_with_fresh_event_ids(monkeypatch):
    publisher = HealthPublisher(make_config(health={"interval_seconds": 0.01}))
    producer = FakeProducer()
    producer.on_send = stop_after(publisher, 3)
    install_producers(monkeypatch, producer)

    await asyncio.wait_for(publisher.run(), RUN_TIMEOUT)

    event_ids = [json.loads(value)["eventId"] for _, value in producer.sent]
    assert len(event_ids) == 3
    assert len(set(event_ids)) == 3


async def test_health_publisher_retries_after_producer_failure(monkeypatch, caplog):
    shrink_retry_backoff(monkeypatch, health_module)
    publisher = HealthPublisher(make_config())
    failing = FakeProducer(start_error=KafkaConnectionError("broker down"))
    working = FakeProducer()
    working.on_send = stop_after(publisher, 1)
    calls = install_producers(monkeypatch, KafkaConnectionError("no broker"), failing, working)

    with caplog.at_level(logging.ERROR, logger="secanod_api_gateway.health"):
        await asyncio.wait_for(publisher.run(), RUN_TIMEOUT)

    assert len(calls) == 3
    assert failing.stopped and failing.sent == []
    assert len(working.sent) == 1
    retries = [r for r in caplog.records if "health publisher error; retrying" in r.getMessage()]
    assert len(retries) == 2


async def test_health_publisher_failure_after_stop_exits_without_retry(monkeypatch, caplog):
    publisher = HealthPublisher(make_config())

    def create_producer(config):
        publisher.stopped.set()
        raise KafkaConnectionError("broker down")

    monkeypatch.setattr(health_module, "create_producer", create_producer)

    with caplog.at_level(logging.ERROR, logger="secanod_api_gateway.health"):
        await asyncio.wait_for(publisher.run(), RUN_TIMEOUT)

    assert not any("retrying" in r.getMessage() for r in caplog.records)


async def test_health_publisher_swallows_producer_close_error(monkeypatch):
    publisher = HealthPublisher(make_config())
    producer = FakeProducer(stop_error=RuntimeError("close failed"))
    producer.on_send = stop_after(publisher, 1)
    install_producers(monkeypatch, producer)

    await asyncio.wait_for(publisher.run(), RUN_TIMEOUT)

    assert producer.stopped and len(producer.sent) == 1


async def test_health_publisher_cancellation_propagates_and_closes_producer(monkeypatch):
    publisher = HealthPublisher(make_config(health={"interval_seconds": 60}))
    producer = FakeProducer()
    first_send = asyncio.Event()

    async def on_send(_: FakeProducer) -> None:
        first_send.set()

    producer.on_send = on_send
    install_producers(monkeypatch, producer)
    task = asyncio.create_task(publisher.run())
    await asyncio.wait_for(first_send.wait(), RUN_TIMEOUT)

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, RUN_TIMEOUT)

    assert producer.stopped


def test_heartbeat_lists_no_sources_when_rule_alerts_disabled():
    config = make_config(
        sources={
            "rule-alerts": {"enabled": False, "topic": "secanod.int.rule-alerts"},
            "detections": {"enabled": False, "topic": "secanod.int.detections"},
        },
        rule_set_id=None,
    )
    payload = heartbeat_message(config)["payload"]
    assert payload["enabledSources"] == []
    assert payload["ruleSetId"] is None
