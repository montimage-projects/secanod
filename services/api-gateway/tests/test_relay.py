from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace
from typing import Any

import pytest
from aiokafka.errors import KafkaConnectionError

from secanod_api_gateway import relay as relay_module
from secanod_api_gateway.config import GatewayConfig
from secanod_api_gateway.detections import DetectionCache, parse_detection
from secanod_api_gateway.relay import DetectionRelay, RuleAlertRelay
from secanod_api_gateway.stix import attack_extension, priority_of
from tests.conftest import (
    FakeProducer,
    bundle_bytes,
    compact_fixture,
    load_fixture,
    make_config,
    shrink_retry_backoff,
)
from tests.detection_fixtures import detection_bytes

RULE4 = "d1-a2-rule4-arp-conflict.json"
RULE5 = "d1-a1-rule5-arp-conflict.json"
RUN_TIMEOUT = 2.0


class FakeConsumer:
    """Stand-in for AIOKafkaConsumer that yields ``values`` as messages."""

    def __init__(
        self,
        values: list[bytes | None],
        on_drained,
        *,
        block: bool = False,
        stop_error=None,
        empty_polls: int = 0,
    ):
        self.values = values
        self.on_drained = on_drained
        self.block = block
        self.stop_error = stop_error
        self.empty_polls = empty_polls
        self.started = asyncio.Event()
        self.stopped = False
        self.position = 0
        self.batch_sizes: list[int] = []
        self.commits = 0

    async def start(self) -> None:
        self.started.set()

    async def stop(self) -> None:
        self.stopped = True
        if self.stop_error is not None:
            raise self.stop_error

    async def commit(self) -> None:
        self.commits += 1

    def __aiter__(self):
        return self._messages()

    async def _messages(self):
        while True:
            batches = await self.getmany()
            if not batches:
                return
            for messages in batches.values():
                for message in messages:
                    yield message

    async def getmany(self, timeout_ms=0, max_records=None):
        if self.empty_polls:
            self.empty_polls -= 1
            return {}
        if self.position < len(self.values):
            end = (
                len(self.values)
                if max_records is None
                else min(len(self.values), self.position + max_records)
            )
            batch = [SimpleNamespace(value=value) for value in self.values[self.position : end]]
            self.position = end
            self.batch_sizes.append(len(batch))
            return {("secanod.int.rule-alerts", 0): batch}
        if self.block:
            await asyncio.Event().wait()
        await self.on_drained()
        return {}


class FakeKafka:
    """Hands out one fake consumer per relay session.

    ``sessions`` holds, per (re)connection, either a list of message values or an exception
    raised by ``create_consumer``. When the last session is drained the relay is stopped.
    """

    def __init__(self, monkeypatch, relay: RuleAlertRelay, sessions: list[Any], **consumer_options):
        self.relay = relay
        self.sessions = list(sessions)
        self.consumer_options = consumer_options
        self.producer_options: list[dict[str, Any]] = []
        self.consumer_calls: list[tuple[str, str | None]] = []
        self.consumer_kwargs: list[dict[str, Any]] = []
        self.consumers: list[FakeConsumer] = []
        self.producers: list[FakeProducer] = []
        self.consumer_started = asyncio.Event()  # shared by every consumer handed out
        monkeypatch.setattr(relay_module, "create_consumer", self.create_consumer)
        monkeypatch.setattr(relay_module, "create_producer", self.create_producer)

    def create_consumer(
        self, config: GatewayConfig, topic: str, group_id: str | None, **kwargs
    ) -> FakeConsumer:
        self.consumer_calls.append((topic, group_id))
        self.consumer_kwargs.append(kwargs)
        if not self.sessions:
            self.relay.stopped.set()
            raise RuntimeError("no more sessions")
        session = self.sessions.pop(0)
        if isinstance(session, Exception):
            raise session
        consumer = FakeConsumer(session, self._drained, **self.consumer_options)
        consumer.started = self.consumer_started
        self.consumers.append(consumer)
        return consumer

    def create_producer(self, config: GatewayConfig) -> FakeProducer:
        options = dict(self.producer_options.pop(0)) if self.producer_options else {}
        on_send = options.pop("on_send", None)
        producer = FakeProducer(**options)
        producer.on_send = on_send
        producer.send_tasks = []

        async def send(topic: str, value: bytes):
            loop = asyncio.get_running_loop()
            completion = loop.create_future()

            async def finish_send() -> None:
                try:
                    await producer.send_and_wait(topic, value)
                except Exception as exc:
                    completion.set_exception(exc)
                else:
                    completion.set_result(None)

            producer.send_tasks.append(loop.create_task(finish_send()))
            await asyncio.sleep(0)
            return completion

        producer.send = send
        self.producers.append(producer)
        return producer

    async def _drained(self) -> None:
        if not self.sessions:
            await self.relay.stop()

    @property
    def sent(self) -> list[tuple[str, bytes]]:
        return [item for producer in self.producers for item in producer.sent]


def relay_with(
    monkeypatch, sessions, config: GatewayConfig | None = None, detection_cache=None, **consumer_options
):
    relay = RuleAlertRelay(config or make_config(), detections=detection_cache)
    return relay, FakeKafka(monkeypatch, relay, sessions, **consumer_options)


def detections_enabled_config() -> GatewayConfig:
    return make_config(
        sources={
            "rule-alerts": {"enabled": True, "topic": "secanod.int.rule-alerts"},
            "detections": {"enabled": True, "topic": "secanod.int.detections"},
        }
    )


def cache_with_detection(**overrides) -> DetectionCache:
    cache = DetectionCache("UC5")
    cache.add(parse_detection(detection_bytes(**overrides)))
    return cache


async def test_relay_forwards_rule_alert_bytes_unchanged_to_alerts_topic(monkeypatch):
    raw = compact_fixture()
    relay, kafka = relay_with(monkeypatch, [[raw]])

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.sent == [("UC5.SECANOD.alerts", raw)]
    assert kafka.consumer_calls == [("secanod.int.rule-alerts", "secanod-api-gateway-relay")]
    assert kafka.consumer_kwargs[0]["enable_auto_commit"] is False
    assert kafka.consumers[0].started.is_set() and kafka.consumers[0].stopped
    assert kafka.producers[0].started and kafka.producers[0].stopped


async def test_relay_merges_cached_detection_when_enabled(monkeypatch):
    raw = compact_fixture()
    cache = cache_with_detection()
    relay, kafka = relay_with(monkeypatch, [[raw]], config=detections_enabled_config(), detection_cache=cache)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(kafka.sent) == 1
    topic, merged_raw = kafka.sent[0]
    assert topic == "UC5.SECANOD.alerts"
    assert merged_raw != raw
    ext = attack_extension(json.loads(merged_raw))
    assert ext["priority"] == "high"
    assert ext["detections"][0]["detection_id"] == "det-fixture-rule20"
    assert kafka.consumer_calls == [("secanod.int.rule-alerts", "secanod-api-gateway-relay")]


async def test_relay_with_flag_off_ignores_detection_cache_and_keeps_bytes_exact(monkeypatch):
    raw = compact_fixture()
    cache = cache_with_detection()
    relay, kafka = relay_with(monkeypatch, [[raw]], detection_cache=cache)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.sent == [("UC5.SECANOD.alerts", raw)]


async def test_detection_relay_adds_valid_detections_and_drops_malformed_input(monkeypatch, caplog):
    cache = DetectionCache("UC5")
    relay = DetectionRelay(detections_enabled_config(), cache)
    kafka = FakeKafka(monkeypatch, relay, [[detection_bytes(), b"not-json", None]])

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(cache) == 1
    assert kafka.consumer_calls == [("secanod.int.detections", None)]
    assert kafka.consumer_kwargs == [{"enable_auto_commit": False}]
    assert kafka.producers == []
    warnings = [record for record in caplog.records if "dropping malformed detection" in record.getMessage()]
    assert len(warnings) == 2
    assert len(kafka.consumer_calls) == 1


async def test_detection_relay_drops_non_string_priority_without_reconnecting(monkeypatch, caplog):
    cache = DetectionCache("UC5")
    relay = DetectionRelay(detections_enabled_config(), cache)
    poisoned = [
        detection_bytes(payload={"priority": value}) for value in (["critical"], {"level": "critical"}, 3)
    ]
    kafka = FakeKafka(monkeypatch, relay, [[*poisoned, detection_bytes()]])

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    # Each poison record is rejected as a DetectionContractError inside the consume loop:
    # the relay never reconnects and still caches the valid detection that follows them.
    assert len(kafka.consumer_calls) == 1
    assert len(cache) == 1
    warnings = [record for record in caplog.records if "dropping malformed detection" in record.getMessage()]
    assert len(warnings) == 3
    assert not any("detection source error; retrying" in record.getMessage() for record in caplog.records)


async def test_detection_relay_drops_deeply_nested_json_without_reconnecting(monkeypatch, caplog):
    cache = DetectionCache("UC5")
    relay = DetectionRelay(detections_enabled_config(), cache)
    deeply_nested = b"[" * 10000 + b"1" + b"]" * 10000
    overlong_integer = b"9" * 5000
    kafka = FakeKafka(monkeypatch, relay, [[deeply_nested, overlong_integer, detection_bytes()]])

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    # RecursionError and plain ValueError from json.loads are converted to DetectionContractError
    # inside the consume loop: the relay never reconnects and still caches the valid detection.
    assert len(kafka.consumer_calls) == 1
    assert len(cache) == 1
    warnings = [record for record in caplog.records if "dropping malformed detection" in record.getMessage()]
    assert len(warnings) == 2
    assert not any("detection source error; retrying" in record.getMessage() for record in caplog.records)


async def test_detection_relay_drops_overflowing_timestamps_without_reconnecting(monkeypatch, caplog):
    cache = DetectionCache("UC5")
    relay = DetectionRelay(detections_enabled_config(), cache)
    poisoned = [
        detection_bytes(timestamp="0001-01-01T00:00:00+01:00"),
        detection_bytes(timestamp="9999-12-31T23:59:59-01:00"),
        detection_bytes(
            payload={"window": {"start": "0001-01-01T00:00:00+01:00", "end": "2023-05-09T12:54:10.000Z"}}
        ),
        detection_bytes(
            payload={"window": {"start": "2023-05-09T12:54:00.000Z", "end": "9999-12-31T23:59:59-01:00"}}
        ),
    ]
    kafka = FakeKafka(monkeypatch, relay, [[*poisoned, detection_bytes()]])

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    # Valid RFC 3339 instants near the datetime limits overflow when normalized to UTC;
    # each poison record must be a DetectionContractError drop inside the consume loop,
    # never a reconnect, and the valid detection that follows is still cached.
    assert len(kafka.consumer_calls) == 1
    assert len(cache) == 1
    warnings = [record for record in caplog.records if "dropping malformed detection" in record.getMessage()]
    assert len(warnings) == 4
    assert not any("detection source error; retrying" in record.getMessage() for record in caplog.records)


async def test_detection_relay_consumes_as_rebuildable_broadcast_cache(monkeypatch):
    # The detection stream feeds a rebuildable broadcast cache, not a work queue: no
    # consumer group (so nothing is partitioned away from this instance) and no committed
    # offsets (so a restart re-reads from the earliest offset instead of resuming empty).
    cache = DetectionCache("UC5")
    relay = DetectionRelay(detections_enabled_config(), cache)
    kafka = FakeKafka(monkeypatch, relay, [[detection_bytes()]])

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.consumer_calls == [("secanod.int.detections", None)]
    assert kafka.consumer_kwargs == [{"enable_auto_commit": False}]


async def test_detection_relay_instances_do_not_partition_the_detection_stream(monkeypatch):
    # Replicas or per-UC gateways consume the same topic without a shared group, so each
    # instance is handed the full stream and builds a full cache instead of a partition slice.
    history = [
        detection_bytes(),
        detection_bytes(eventId="event-2", payload={"detectionId": "det-2"}),
    ]
    caches = []
    for _ in range(2):
        cache = DetectionCache("UC5")
        relay = DetectionRelay(detections_enabled_config(), cache)
        kafka = FakeKafka(monkeypatch, relay, [list(history)])

        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

        assert kafka.consumer_calls == [("secanod.int.detections", None)]
        assert kafka.consumer_kwargs == [{"enable_auto_commit": False}]
        caches.append(cache)

    assert len(caches[0]) == 2
    assert len(caches[1]) == 2
    assert caches[0].matches(load_fixture()) and caches[1].matches(load_fixture())


async def test_detection_relay_rebuilds_full_cache_after_restart(monkeypatch):
    # A restarted instance has no committed offsets to resume from: its re-created consumer
    # is again group-less and commit-less, so it re-reads the topic from the earliest offset
    # and the replayed history merges with later rule alerts exactly like before the restart.
    shrink_retry_backoff(monkeypatch, relay_module)
    cache = DetectionCache("UC5")
    relay = DetectionRelay(detections_enabled_config(), cache)
    history = [
        detection_bytes(),
        detection_bytes(eventId="event-2", payload={"detectionId": "det-2"}),
    ]
    sessions = [list(history), KafkaConnectionError("broker down"), list(history)]
    kafka = FakeKafka(monkeypatch, relay, sessions)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(kafka.consumer_calls) == 3
    assert kafka.consumer_calls == [("secanod.int.detections", None)] * 3
    assert kafka.consumer_kwargs == [{"enable_auto_commit": False}] * 3
    # Replaying the full history after the restart neither duplicates nor drops entries.
    assert len(cache) == 2
    assert [detection.detection_id for detection in cache.matches(load_fixture())] == [
        "det-fixture-rule20",
        "det-2",
    ]


def surrogate_poisoned_detection_bytes() -> bytes:
    # A lone surrogate cannot be encoded to UTF-8, so it arrives as a \uXXXX escape in
    # otherwise valid JSON; json.loads restores it as an unpaired surrogate code point.
    return detection_bytes().replace(b"brute-force", b"brute-force\\ud800")


async def test_detection_relay_drops_surrogate_poisoned_detection_without_reconnecting(monkeypatch, caplog):
    cache = DetectionCache("UC5")
    relay = DetectionRelay(detections_enabled_config(), cache)
    kafka = FakeKafka(monkeypatch, relay, [[surrogate_poisoned_detection_bytes(), detection_bytes()]])

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    # The poisoned detection is rejected as a DetectionContractError inside the consume
    # loop: the relay never reconnects and still caches the valid detection that follows.
    assert len(kafka.consumer_calls) == 1
    assert len(cache) == 1
    warnings = [record for record in caplog.records if "dropping malformed detection" in record.getMessage()]
    assert len(warnings) == 1
    assert "surrogate" in warnings[0].getMessage()
    assert not any("detection source error; retrying" in record.getMessage() for record in caplog.records)


async def test_relay_drops_surrogate_poisoned_alert_without_reconnecting(monkeypatch, caplog):
    # A lone surrogate in the matched alert would raise UnicodeEncodeError when the merged
    # bundle is serialized with ensure_ascii=False; rejected at the input boundary it is a
    # per-message contract drop that neither loses the alert to a reconnect nor loops.
    cache = cache_with_detection()
    poisoned = compact_fixture().replace(b"MMT-Probe 3", b"MMT-Probe 3\\ud800")
    raw = compact_fixture()
    relay, kafka = relay_with(
        monkeypatch, [[poisoned, raw]], config=detections_enabled_config(), detection_cache=cache
    )

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(kafka.consumer_calls) == 1, "surrogate-poisoned alert must not force a reconnect"
    assert len(kafka.sent) == 1
    assert kafka.sent[0][0] == "UC5.SECANOD.alerts"
    warnings = [record for record in caplog.records if "dropping malformed rule alert" in record.getMessage()]
    assert len(warnings) == 1
    assert "surrogate" in warnings[0].getMessage()
    assert not any("relay error" in record.getMessage() for record in caplog.records)


def deeply_nested_alert_bytes(depth: int = 500) -> bytes:
    # json.loads still parses nesting around depth 500 where copy.deepcopy already raises
    # RecursionError, so this is a parseable bundle that the merge path must never copy.
    bundle = load_fixture()
    attack = next(obj for obj in bundle["objects"] if obj["type"] == "x-attack-type")
    value = 1
    for _ in range(depth):
        value = [value]
    attack["x_deep"] = value
    return json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


async def test_relay_drops_deeply_nested_alert_without_reconnecting(monkeypatch, caplog):
    # A depth-500 custom property parses fine but copy.deepcopy raises RecursionError on it;
    # rejected as a contract error it is a per-message drop that neither loses the alert to
    # a reconnect nor loops, and the valid alert that follows is still merged and forwarded.
    cache = cache_with_detection()
    poisoned = deeply_nested_alert_bytes()
    raw = compact_fixture()
    relay, kafka = relay_with(
        monkeypatch, [[poisoned, raw]], config=detections_enabled_config(), detection_cache=cache
    )

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(kafka.consumer_calls) == 1, "deeply nested alert must not force a reconnect"
    assert len(kafka.sent) == 1
    assert kafka.sent[0][0] == "UC5.SECANOD.alerts"
    warnings = [record for record in caplog.records if "dropping malformed rule alert" in record.getMessage()]
    assert len(warnings) == 1
    assert "nested too deeply" in warnings[0].getMessage()
    assert not any("relay error" in record.getMessage() for record in caplog.records)


async def test_relay_drops_parser_level_malformed_alerts_without_reconnecting(monkeypatch, caplog):
    poisoned = [b"[" * 10000 + b"]" * 10000, b"9" * 5000]
    raw = compact_fixture()
    relay, kafka = relay_with(monkeypatch, [[*poisoned, raw]])

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(kafka.consumer_calls) == 1, "parser-level malformed alerts must not force a reconnect"
    assert kafka.sent == [("UC5.SECANOD.alerts", raw)]
    warnings = [record for record in caplog.records if "dropping malformed rule alert" in record.getMessage()]
    assert len(warnings) == len(poisoned)
    assert not any("relay error" in record.getMessage() for record in caplog.records)


def alert_bytes_with_first_observed(first_observed) -> bytes:
    bundle = load_fixture()
    observed = next(obj for obj in bundle["objects"] if obj["type"] == "observed-data")
    observed["first_observed"] = first_observed
    observed["last_observed"] = first_observed
    return json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode()


async def test_relay_forwards_overflowing_alert_times_without_reconnecting(monkeypatch, caplog):
    cache = cache_with_detection()
    poisoned = alert_bytes_with_first_observed("0001-01-01T00:00:00+01:00")
    relay, kafka = relay_with(
        monkeypatch, [[poisoned]], config=detections_enabled_config(), detection_cache=cache
    )

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    # The overflowing alert instant simply yields no detection match: the alert is still
    # forwarded byte-exact on a single connection instead of crashing the relay.
    assert len(kafka.consumer_calls) == 1, "overflowing alert times must not force a reconnect"
    assert kafka.sent == [("UC5.SECANOD.alerts", poisoned)]
    assert not any("relay error" in r.getMessage() for r in caplog.records)


async def test_detection_relay_retries_after_broker_connection_failure(monkeypatch, caplog):
    shrink_retry_backoff(monkeypatch, relay_module)
    cache = DetectionCache("UC5")
    relay = DetectionRelay(detections_enabled_config(), cache)
    kafka = FakeKafka(monkeypatch, relay, [KafkaConnectionError("broker down"), [detection_bytes()]])

    with caplog.at_level(logging.ERROR, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(kafka.consumer_calls) == 2
    assert len(cache) == 1
    assert any("detection source error; retrying" in record.getMessage() for record in caplog.records)


async def test_relay_uses_configured_group_id_and_output_topic(monkeypatch):
    config = make_config(
        uc="UC1",
        kafka={"group_id": "gw-a"},
        output={"alerts_topic": "custom.{uc}.alerts", "health_topic": "{uc}.SECANOD.health"},
    )
    raw = compact_fixture()
    relay, kafka = relay_with(monkeypatch, [[raw]], config=config)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.consumer_calls == [("secanod.int.rule-alerts", "gw-a-relay")]
    assert kafka.sent == [("custom.UC1.alerts", raw)]


async def test_relay_drops_excluded_rule(monkeypatch):
    config = make_config(filters={"exclude_rules": ["20"]})
    rule20, rule4 = compact_fixture(), compact_fixture(RULE4)
    relay, kafka = relay_with(monkeypatch, [[rule20, rule4]], config=config)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.sent == [("UC5.SECANOD.alerts", rule4)]


async def test_relay_include_rules_forwards_only_listed_rules(monkeypatch):
    config = make_config(filters={"include_rules": ["5"]})
    rule5 = compact_fixture(RULE5)
    messages = [compact_fixture(), rule5, compact_fixture(RULE4)]
    relay, kafka = relay_with(monkeypatch, [messages], config=config)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.sent == [("UC5.SECANOD.alerts", rule5)]


async def test_relay_drops_alert_below_min_priority(monkeypatch):
    config = make_config(filters={"min_priority": "high"})
    low = bundle_bytes(priority="low")
    medium = bundle_bytes(priority="medium")
    high = bundle_bytes(priority="high")
    critical = bundle_bytes(priority="critical")
    relay, kafka = relay_with(monkeypatch, [[low, medium, high, critical]], config=config)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert [value for _, value in kafka.sent] == [high, critical]


async def test_relay_applies_priority_override_only_to_matching_rule(monkeypatch):
    config = make_config(priority_overrides={"20": "low"})
    rule20, rule4 = compact_fixture(), compact_fixture(RULE4)
    relay, kafka = relay_with(monkeypatch, [[rule20, rule4]], config=config)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    (topic, overridden), (_, untouched) = kafka.sent
    assert topic == "UC5.SECANOD.alerts"
    assert priority_of(json.loads(overridden)) == "low"
    assert json.loads(overridden)["id"] == json.loads(rule20)["id"]
    assert untouched == rule4


async def test_relay_filters_on_original_priority_before_override(monkeypatch):
    # min_priority is checked against the probe's priority; the override is applied afterwards.
    config = make_config(filters={"min_priority": "high"}, priority_overrides={"20": "low"})
    relay, kafka = relay_with(monkeypatch, [[compact_fixture()]], config=config)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(kafka.sent) == 1
    assert priority_of(json.loads(kafka.sent[0][1])) == "low"


async def test_relay_drops_malformed_and_tombstone_messages_and_keeps_consuming(monkeypatch, caplog):
    raw = compact_fixture()
    malformed = [
        b"not-json",
        None,
        b'{"type": "bundle"}',
        b"[]",
        b"\x80\x81 not utf-8",
        bundle_bytes(priority="urgent"),
    ]
    relay, kafka = relay_with(monkeypatch, [[*malformed, raw]])

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.sent == [("UC5.SECANOD.alerts", raw)]
    assert len(kafka.consumer_calls) == 1, "malformed input must not force a reconnect"
    warnings = [r for r in caplog.records if "dropping malformed rule alert" in r.getMessage()]
    # Unknown priority is a valid bundle filtered out silently; the other five are contract errors.
    assert len(warnings) == 5
    assert not any("relay error" in r.getMessage() for r in caplog.records)


def alert_bytes_with_object_refs(refs) -> bytes:
    bundle = load_fixture()
    observed = next(obj for obj in bundle["objects"] if obj["type"] == "observed-data")
    observed["object_refs"] = refs
    return json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode()


async def test_relay_drops_malformed_object_refs_without_reconnecting(monkeypatch, caplog):
    cache = cache_with_detection()
    raw = compact_fixture()
    poisoned = [alert_bytes_with_object_refs(refs) for refs in (7, [[]], [7])]
    relay, kafka = relay_with(
        monkeypatch, [[*poisoned, raw]], config=detections_enabled_config(), detection_cache=cache
    )

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    # Each poison message is rejected as a StixContractError inside the consume loop: the
    # relay never reconnects and still forwards (and merges) the valid alert that follows.
    assert len(kafka.consumer_calls) == 1, "malformed object_refs must not force a reconnect"
    assert len(kafka.sent) == 1
    assert kafka.sent[0][0] == "UC5.SECANOD.alerts"
    warnings = [r for r in caplog.records if "dropping malformed rule alert" in r.getMessage()]
    assert len(warnings) == 3
    assert not any("relay error" in r.getMessage() for r in caplog.records)


async def test_relay_stops_mid_stream_without_forwarding_remaining_messages(monkeypatch):
    first, second = compact_fixture(), compact_fixture(RULE4)
    relay, kafka = relay_with(monkeypatch, [[first, second]])

    async def stop_after_first_send(producer: FakeProducer) -> None:
        await relay.stop()

    kafka.producer_options.append({"on_send": stop_after_first_send})

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.sent == [("UC5.SECANOD.alerts", first)]
    assert kafka.consumers[0].commits == 0
    assert kafka.consumers[0].stopped and kafka.producers[0].stopped


async def test_relay_retries_after_broker_connection_failure(monkeypatch, caplog):
    shrink_retry_backoff(monkeypatch, relay_module)
    raw = compact_fixture()
    relay, kafka = relay_with(monkeypatch, [KafkaConnectionError("broker down"), [raw]])

    with caplog.at_level(logging.ERROR, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(kafka.consumer_calls) == 2
    assert kafka.sent == [("UC5.SECANOD.alerts", raw)]
    assert any("relay error; retrying" in r.getMessage() for r in caplog.records)


async def test_relay_closes_consumer_when_producer_start_fails_then_retries(monkeypatch):
    shrink_retry_backoff(monkeypatch, relay_module)
    raw = compact_fixture()
    relay, kafka = relay_with(monkeypatch, [[raw], [raw]])
    kafka.producer_options.append({"start_error": KafkaConnectionError("producer down")})

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    failed_consumer, failed_producer = kafka.consumers[0], kafka.producers[0]
    assert failed_consumer.stopped and failed_producer.stopped
    assert failed_producer.sent == []
    assert kafka.sent == [("UC5.SECANOD.alerts", raw)]


async def test_relay_swallows_errors_while_closing_clients(monkeypatch):
    raw = compact_fixture()
    relay, kafka = relay_with(monkeypatch, [[raw]], stop_error=RuntimeError("consumer close"))
    kafka.producer_options.append({"stop_error": RuntimeError("producer close")})

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.sent == [("UC5.SECANOD.alerts", raw)]
    assert kafka.consumers[0].stopped and kafka.producers[0].stopped


async def test_relay_failure_after_stop_exits_without_retry(monkeypatch, caplog):
    relay, kafka = relay_with(monkeypatch, [])  # create_consumer stops the relay, then raises

    with caplog.at_level(logging.ERROR, logger="secanod_api_gateway.relay"):
        await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert len(kafka.consumer_calls) == 1
    assert not any("retrying" in r.getMessage() for r in caplog.records)


async def test_relay_does_not_start_when_already_stopped(monkeypatch):
    relay, kafka = relay_with(monkeypatch, [[compact_fixture()]])
    await relay.stop()

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.consumer_calls == []


async def test_relay_cancellation_propagates_and_closes_clients(monkeypatch):
    relay, kafka = relay_with(monkeypatch, [[]], block=True)
    task = asyncio.create_task(relay.run())
    await asyncio.wait_for(kafka.consumer_started.wait(), RUN_TIMEOUT)

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, RUN_TIMEOUT)

    assert kafka.consumers[0].stopped and kafka.producers[0].stopped


async def test_relay_reads_at_most_configured_max_poll_records(monkeypatch):
    config = make_config(kafka={"consumer_max_poll_records": 2})
    raw = compact_fixture()
    relay, kafka = relay_with(monkeypatch, [[raw, raw, raw, raw, raw]], config=config)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.consumers[0].batch_sizes == [2, 2, 1]
    assert kafka.consumers[0].commits == 3
    assert kafka.sent == [("UC5.SECANOD.alerts", raw)] * 5


async def test_relay_inflight_message_limit_waits_for_oldest_completion(monkeypatch):
    first, second = compact_fixture(), compact_fixture(RULE4)
    relay, kafka = relay_with(monkeypatch, [[first, second]])
    started = asyncio.Event()
    release = asyncio.Event()
    sends = 0

    async def hold_first_send(producer: FakeProducer) -> None:
        nonlocal sends
        sends += 1
        if sends == 1:
            started.set()
            await release.wait()

    kafka.producer_options.append({"on_send": hold_first_send})
    task = asyncio.create_task(relay.run())
    await asyncio.wait_for(started.wait(), RUN_TIMEOUT)
    for _ in range(5):
        await asyncio.sleep(0)

    assert [value for _, value in kafka.sent] == [first]
    assert not task.done()

    release.set()
    await asyncio.wait_for(task, RUN_TIMEOUT)

    assert [value for _, value in kafka.sent] == [first, second]


async def test_relay_inflight_byte_limit_waits_for_oldest_completion(monkeypatch):
    first, second = compact_fixture(), compact_fixture(RULE4)
    largest = max(len(first), len(second))
    config = make_config(
        kafka={
            "producer_max_inflight_messages": 10,
            "producer_max_inflight_bytes": largest,
            "producer_max_request_size": largest,
            "producer_max_batch_size": 1024,
        }
    )
    relay, kafka = relay_with(monkeypatch, [[first, second]], config=config)
    started = asyncio.Event()
    release = asyncio.Event()
    sends = 0

    async def hold_first_send(producer: FakeProducer) -> None:
        nonlocal sends
        sends += 1
        if sends == 1:
            started.set()
            await release.wait()

    kafka.producer_options.append({"on_send": hold_first_send})
    task = asyncio.create_task(relay.run())
    await asyncio.wait_for(started.wait(), RUN_TIMEOUT)
    for _ in range(5):
        await asyncio.sleep(0)

    assert [value for _, value in kafka.sent] == [first]
    assert not task.done()

    release.set()
    await asyncio.wait_for(task, RUN_TIMEOUT)

    assert [value for _, value in kafka.sent] == [first, second]


async def test_relay_does_not_commit_empty_polls(monkeypatch):
    raw = compact_fixture()
    relay, kafka = relay_with(monkeypatch, [[raw]], empty_polls=1)

    await asyncio.wait_for(relay.run(), RUN_TIMEOUT)

    assert kafka.consumers[0].commits == 1
    assert kafka.sent == [("UC5.SECANOD.alerts", raw)]
