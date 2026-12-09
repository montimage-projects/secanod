from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from secanod_api_gateway.measure_a4_replay import (
    build_parser,
    load_fixture,
    measure_replay,
    percentile,
    sample_payloads,
    summarize_measurement,
)
from secanod_api_gateway.stix import load_bundle

FIXTURE = Path("fixtures/stix/d1-a4/d1-a4-rule231-unauthorised-access.json")
RAW_FIXTURE = FIXTURE.read_bytes()

METADATA = {"attack_name": "attack", "rule_id": "231", "input_source": "source.pcap"}


class FakeProducer:
    def __init__(self):
        self.sent = []
        self.started = False
        self.stopped = False

    async def start(self):
        self.started = True

    async def stop(self):
        self.stopped = True

    async def send_and_wait(self, topic, value):
        self.sent.append((topic, value))


class FakeConsumer:
    def __init__(self, payloads):
        self.queue = asyncio.Queue()
        for payload in payloads:
            self.queue.put_nowait(payload)
        self.started = False
        self.stopped = False

    async def start(self):
        self.started = True

    async def stop(self):
        self.stopped = True

    async def getone(self):
        return await self.queue.get()


class Message:
    def __init__(self, value):
        self.value = value


def small_template() -> bytes:
    bundle = {
        "type": "bundle",
        "id": "bundle--187a38a3-9b54-4da8-9dc5-de402bf63d66",
        "objects": [
            {
                "type": "observed-data",
                "id": "observed-data--5aac2c09-1647-4355-8c2f-348aef11a90b",
                "first_observed": "2027-01-10T10:03:00.000Z",
            },
            {
                "type": "x-mmt-session",
                "id": "x-mmt-session--187a38a3-9b54-4da8-9dc5-de402bf63d66",
            },
        ],
    }
    return json.dumps(bundle, indent=2).encode("utf-8")


def replay_kwargs(count, timeout=0.05, drain=0.02):
    return {
        "count": count,
        "input_topic": "in",
        "output_topic": "out",
        "fixture": FIXTURE,
        "metadata": METADATA,
        "timeout_seconds": timeout,
        "drain_seconds": drain,
    }


def test_committed_fixture_is_the_a4_replay_fixture():
    payload, metadata = load_fixture(FIXTURE)
    assert json.loads(payload)["id"] == "bundle--187a38a3-9b54-4da8-9dc5-de402bf63d66"
    assert metadata["attack_name"] == "Unauthorised access followed by connection flood."
    assert metadata["rule_id"] == "231"
    assert metadata["input_source"] == "synthetic-d1-a1-a4.pcap"


def test_load_fixture_rejects_non_bundle_json(tmp_path):
    path = tmp_path / "not-a-bundle.json"
    path.write_text('{"type":"not-a-bundle"}', encoding="utf-8")
    with pytest.raises(ValueError, match="STIX bundle"):
        load_fixture(path)


def test_sample_payloads_are_deterministic_distinct_and_size_preserving():
    first = sample_payloads(RAW_FIXTURE, 50)
    second = sample_payloads(RAW_FIXTURE, 50)
    assert first == second
    assert len(set(first)) == 50
    assert all(len(sample) == len(RAW_FIXTURE) for sample in first)
    assert all(sample != RAW_FIXTURE for sample in first)


def test_sample_payloads_stay_contract_valid_with_unique_bundle_and_session_ids():
    samples = [json.loads(sample) for sample in sample_payloads(RAW_FIXTURE, 5)]
    bundle_ids = [sample["id"] for sample in samples]
    assert len(set(bundle_ids)) == 5
    assert "bundle--187a38a3-9b54-4da8-9dc5-de402bf63d66" not in bundle_ids
    for raw, sample in zip(sample_payloads(RAW_FIXTURE, 5), samples, strict=True):
        assert load_bundle(raw) is not None
        session = next(obj for obj in sample["objects"] if obj["type"] == "x-mmt-session")
        assert session["id"] == "x-mmt-session--" + sample["id"].split("--", 1)[1]


def test_sample_payloads_shift_alert_timestamps_per_sample():
    samples = [json.loads(sample) for sample in sample_payloads(RAW_FIXTURE, 3)]
    observed = [
        next(obj for obj in sample["objects"] if obj["type"] == "observed-data")["first_observed"]
        for sample in samples
    ]
    assert observed == [
        "2027-01-10T10:03:00.000Z",
        "2027-01-10T10:03:00.001Z",
        "2027-01-10T10:03:00.002Z",
    ]


def test_sample_payloads_reject_template_without_uuid_bundle_id():
    with pytest.raises(ValueError, match="UUID"):
        sample_payloads(b'{"type":"bundle","id":"bundle--not-a-uuid","objects":[]}', 1)


def test_percentile_uses_nearest_rank_without_inventing_samples():
    assert percentile([1.0, 2.0, 3.0, 4.0], 50) == 2.0
    assert percentile([1.0, 2.0, 3.0, 4.0], 95) == 4.0
    assert percentile([], 95) is None


def test_summary_reports_latency_volume_loss_and_integrity_breakdown():
    summary = summarize_measurement(
        fixture=FIXTURE,
        metadata=METADATA,
        input_topic="in",
        output_topic="out",
        payload_size=100,
        requested=4,
        sent=4,
        distinct_inputs=4,
        latencies=[0.2, 0.1, 0.2],
        received=4,
        matched=3,
        duplicates=1,
        unexpected=0,
        output_bytes=400,
        elapsed=0.5,
        timed_out=True,
    )
    assert summary["latency_ms"]["count"] == 3
    assert summary["latency_ms"]["max"] == 200.0
    assert summary["volume"]["sent_messages"] == 4
    assert summary["volume"]["distinct_input_payloads"] == 4
    assert summary["volume"]["received_messages"] == 4
    assert summary["volume"]["matched_messages"] == 3
    assert summary["volume"]["lost_messages"] == 1
    assert summary["volume"]["input_bytes"] == 400
    assert summary["volume"]["output_bytes"] == 400
    assert summary["integrity"]["byte_exact_outputs"] == 3
    assert summary["integrity"]["duplicate_outputs"] == 1
    assert summary["integrity"]["unexpected_outputs"] == 0
    assert summary["integrity"]["timed_out"] is True


@pytest.mark.asyncio
async def test_measure_replay_sends_distinct_copies_and_pairs_them_by_content():
    template = small_template()
    samples = sample_payloads(template, 3)
    producer = FakeProducer()
    consumer = FakeConsumer([Message(sample) for sample in reversed(samples)])
    result = await measure_replay(producer, consumer, template, **replay_kwargs(3))
    assert producer.started and producer.stopped
    assert consumer.started and consumer.stopped
    sent_payloads = [value for _, value in producer.sent]
    assert len(set(sent_payloads)) == 3
    assert sent_payloads == samples
    assert all(len(value) == len(template) for value in sent_payloads)
    assert result["volume"]["sent_messages"] == 3
    assert result["volume"]["distinct_input_payloads"] == 3
    assert result["volume"]["received_messages"] == 3
    assert result["volume"]["matched_messages"] == 3
    assert result["volume"]["lost_messages"] == 0
    assert result["integrity"]["byte_exact_outputs"] == 3
    assert result["integrity"]["duplicate_outputs"] == 0
    assert result["integrity"]["unexpected_outputs"] == 0
    assert result["integrity"]["timed_out"] is False
    assert result["latency_ms"]["count"] == 3


@pytest.mark.asyncio
async def test_measure_replay_never_counts_a_duplicate_as_receipt_of_a_missing_input():
    template = small_template()
    first, _, third = sample_payloads(template, 3)
    # The second input is dropped and the first is duplicated: three outputs for
    # three inputs, but not a clean replay. Ordering pairing would hide the loss.
    consumer = FakeConsumer([Message(first), Message(first), Message(third)])
    result = await measure_replay(FakeProducer(), consumer, template, **replay_kwargs(3))
    assert result["volume"]["received_messages"] == 3
    assert result["volume"]["matched_messages"] == 2
    assert result["volume"]["lost_messages"] == 1
    assert result["integrity"]["duplicate_outputs"] == 1
    assert result["integrity"]["unexpected_outputs"] == 0
    assert result["integrity"]["timed_out"] is True
    assert result["latency_ms"]["count"] == 2


@pytest.mark.asyncio
async def test_measure_replay_reports_altered_outputs_as_unexpected_and_the_input_as_lost():
    template = small_template()
    first, second = sample_payloads(template, 2)
    altered = b"X" + second[1:]
    assert altered not in sample_payloads(template, 2)
    consumer = FakeConsumer([Message(first), Message(altered)])
    result = await measure_replay(FakeProducer(), consumer, template, **replay_kwargs(2))
    assert result["volume"]["matched_messages"] == 1
    assert result["volume"]["lost_messages"] == 1
    assert result["integrity"]["byte_exact_outputs"] == 1
    assert result["integrity"]["unexpected_outputs"] == 1


@pytest.mark.asyncio
async def test_measure_replay_drains_late_duplicates_after_all_inputs_matched():
    template = small_template()
    first, second = sample_payloads(template, 2)
    # The duplicate of the first input arrives only after every input matched;
    # without the drain phase the harness would have stopped before seeing it.
    consumer = FakeConsumer([Message(first), Message(second), Message(first)])
    result = await measure_replay(FakeProducer(), consumer, template, **replay_kwargs(2, drain=0.05))
    assert result["volume"]["matched_messages"] == 2
    assert result["volume"]["lost_messages"] == 0
    assert result["volume"]["received_messages"] == 3
    assert result["integrity"]["duplicate_outputs"] == 1
    assert result["integrity"]["timed_out"] is False


@pytest.mark.asyncio
async def test_measure_replay_counts_completely_unknown_outputs_as_unexpected():
    template = small_template()
    first, second = sample_payloads(template, 2)
    foreign = b'{"type":"bundle","id":"bundle--00000000-0000-0000-0000-000000000000"}'
    consumer = FakeConsumer([Message(first), Message(foreign), Message(second)])
    result = await measure_replay(FakeProducer(), consumer, template, **replay_kwargs(2, drain=0.05))
    assert result["volume"]["matched_messages"] == 2
    assert result["integrity"]["unexpected_outputs"] == 1
    assert result["integrity"]["byte_exact_outputs"] == 2


def test_parser_defaults_to_existing_topics_and_a4_fixture():
    args = build_parser().parse_args([])
    assert args.input_topic == "secanod.int.rule-alerts"
    assert args.output_topic == "UC5.SECANOD.alerts"
    assert args.fixture == FIXTURE
    assert args.count == 300
    assert args.drain_seconds == 3.0
