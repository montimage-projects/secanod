import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

from secanod_llm_engine.config import EngineConfig
from secanod_llm_engine.contracts import validate_message
from secanod_llm_engine.detection.llm import LLMError, MockReasoningClient
from secanod_llm_engine.streaming import MMTEvidenceDetector, StreamingEngine, events_from_envelope

BASE = 1_700_000_000.0


def session(offset, packets):
    return [
        100,
        3,
        "synthetic",
        BASE + offset + 0.1,
        1,
        0,
        "99.178.354.993",
        "99.178.354.993",
        packets,
        packets * 51,
        packets - 4,
        (packets - 4) * 51,
        4,
        68,
        2,
        34,
        1,
        1,
        BASE + offset,
        "198.18.0.10",
        "192.0.2.1",
        "02:00:00:00:00:01",
        "02:00:00:00:00:02",
        1,
        8080,
        34000 + int(offset),
    ]


def event(offset):
    return [
        1000,
        3,
        "synthetic",
        BASE + offset + 0.5,
        "ip-event",
        "198.18.0.10",
        6,
        "198.18.0.10",
        "99.178",
    ]


def envelope(report, index):
    return json.dumps(
        {
            "eventId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"test-input-{index}")),
            "eventType": "MmtReport",
            "eventSource": "mmt-probe-test",
            "timestamp": datetime.fromtimestamp(BASE + index / 10, tz=UTC)
            .isoformat()
            .replace("+00:00", "Z"),
            "specVersion": "1.0",
            "payload": {"report": report},
        },
        separators=(",", ":"),
    ).encode()


def event_at(timestamp):
    report = event(0)
    report[3] = timestamp
    return report


def feedback_envelope(payload, index, timestamp="2026-12-06T01:30:00.000Z"):
    return json.dumps(
        {
            "eventId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"test-feedback-{index}")),
            "eventType": "AlertFeedbackSubmitted",
            "eventSource": "secanod.gateway",
            "timestamp": timestamp,
            "specVersion": "1.0",
            "payload": payload,
        },
        separators=(",", ":"),
    ).encode()


def false_positive_payload(**changes):
    payload = {
        "feedbackId": "fb-test-fp",
        "type": "false_positive",
        "alertId": "bundle--11111111-1111-4111-8111-111111111111",
        "reason": "benign scanner",
        "operator": "analyst-1",
        "uc": "UC5",
    }
    payload.update(changes)
    return payload


def false_negative_payload(**changes):
    payload = {
        "feedbackId": "fb-test-fn",
        "type": "false_negative",
        "window": {"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"},
        "entity": {"ip": "192.0.2.20"},
        "expected": {"ruleId": "20"},
        "evidenceRef": "evidence://synthetic/fn",
        "operator": "analyst-1",
        "uc": "UC5",
    }
    payload.update(changes)
    return payload


def feedback_message(
    payload, index=0, offset=0, topic="secanod.int.feedback", timestamp="2026-12-06T01:30:00.000Z"
):
    return Message(feedback_envelope(payload, index, timestamp), offset=offset, topic=topic)


def watermark_message(timestamp, index, offset, partition=0):
    return Message(envelope(event_at(timestamp), index), partition=partition, offset=offset)


def input_id(message):
    return json.loads(message.value().decode("utf-8"))["eventId"]


def heartbeat_messages():
    path = Path("tests/fixtures/mmt/mmt-ocpp-heartbeat-alert-sample.jsonl")
    messages = []
    for index, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        messages.append(Message(envelope(json.loads(line), index), offset=index))
    return messages


class Message:
    def __init__(self, value, partition=0, offset=0, topic="secanod.int.events"):
        self._value = value
        self._partition = partition
        self._offset = offset
        self._topic = topic

    def error(self):
        return None

    def value(self):
        return self._value

    def topic(self):
        return self._topic

    def partition(self):
        return self._partition

    def offset(self):
        return self._offset


class FakeConsumer:
    def __init__(self, messages=()):
        self.messages = list(messages)
        self.committed = []

    def poll(self, timeout):
        return self.messages.pop(0) if self.messages else None

    def commit(self, message, asynchronous=False):
        self.committed.append(message)

    def close(self):
        pass


class FakePublisher:
    def __init__(self):
        self.messages = []
        self.flushes = 0

    def publish(self, topic, message):
        self.messages.append((topic, message))

    def flush(self):
        self.flushes += 1


class FailingFlushPublisher(FakePublisher):
    def __init__(self):
        super().__init__()
        self.fail = True

    def flush(self):
        if self.fail:
            raise RuntimeError("synthetic publisher flush failure")
        super().flush()


class FlakyReasoningClient:
    name = "flaky-llm"
    version = "test"

    def __init__(self):
        self.fail = True
        self.calls = 0

    def assess(self, serialized_window):
        self.calls += 1
        if self.fail:
            raise LLMError("LLM endpoint call failed: timed out")
        return MockReasoningClient().assess(serialized_window)


def input_messages():
    reports = [
        session(0, 30),
        event(0),
        session(2, 42),
        event(2),
        session(4, 35),
        event(4),
    ]
    return [Message(envelope(report, index), offset=index) for index, report in enumerate(reports)]


def make_engine(consumer, publisher, config=None, reasoning=None):
    return StreamingEngine(
        consumer=consumer,
        publisher=publisher,
        config=config or EngineConfig(),
        detector=MMTEvidenceDetector(),
        reasoning=reasoning or MockReasoningClient(),
        output_topic="secanod.int.detections",
        idle_flush_seconds=0.0,
    )


def test_envelope_unwraps_payload_report():
    event_id, events = events_from_envelope(envelope(session(0, 30), 0), "UC5")
    assert uuid.UUID(event_id)
    assert len(events) == 1
    assert events[0].source_type == "mmt_session"
    assert events[0].entity_ip == "198.18.0.10"


def test_envelope_accepts_native_csv_payload_report():
    report_line = next(
        line
        for line in Path("tests/fixtures/mmt/mmt-native-probe-sample.csv")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.startswith("100,")
    )
    event_id, events = events_from_envelope(envelope(report_line, 0), "UC5")
    assert uuid.UUID(event_id)
    assert len(events) == 1
    assert events[0].source_type == "mmt_session"
    assert events[0].entity_ip == "157.159.103.19"
    assert events[0].attributes["server_port"] == 137.0


def test_streaming_engine_publishes_schema_valid_detection():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    messages = input_messages()
    for message in messages:
        assert engine.handle_message(message)
    assert consumer.committed == []
    assert engine.flush() == 1
    assert len(publisher.messages) == 1
    topic, detection = publisher.messages[0]
    assert topic == "secanod.int.detections"
    validate_message(detection, "o5-anomaly-classified.schema.json")
    assert detection["eventType"] == "AnomalyClassified"
    assert len(detection["payload"]["indicators"]) >= 2
    assert consumer.committed == []

    advance = watermark_message(BASE + 41, 100, len(messages))
    assert engine.handle_message(advance)
    assert engine.flush() == 0
    assert consumer.committed == [messages[-1]]


def test_readme_documents_streaming_session_coverage_semantics():
    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    assert "covering `[flow start," in readme
    assert "report timestamp]`" in readme
    assert "coverage interval never creates additional" in readme
    assert "session telemetry alone does not raise a detection" in readme


def test_long_lived_session_report_correlates_with_packet_time_event_burst():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    long_session = session(0, 30)
    long_session[3] = BASE + 109.9
    event_only = event(96)
    event_only[5] = "198.18.0.11"
    event_only[7] = "198.18.0.11"
    session_only = session(0, 31)
    session_only[3] = BASE + 109.8
    session_only[19] = "198.18.0.12"
    messages = [
        Message(envelope(event(95), 0), offset=0),
        Message(envelope(event_only, 1), offset=1),
        Message(envelope(session_only, 2), offset=2),
        Message(envelope(long_session, 3), offset=3),
    ]

    assert [engine.handle_message(message) for message in messages] == [True] * 4
    assert engine.flush() == 1

    assert len(publisher.messages) == 1
    _, detection = publisher.messages[0]
    validate_message(detection, "o5-anomaly-classified.schema.json")
    payload = detection["payload"]
    assert payload["entity"]["ip"] == "198.18.0.10"
    assert payload["window"] == {
        "start": "2023-11-14T22:14:50Z",
        "end": "2023-11-14T22:15:00Z",
    }
    assert {item["signal"] for item in payload["indicators"]} == {
        "network_event",
        "network_flow",
    }


def test_ocpp_security_alert_and_session_publish_schema_valid_detection():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    messages = heartbeat_messages()

    assert [engine.handle_message(message) for message in messages] == [False, True, True]
    assert engine.flush() == 1

    assert len(publisher.messages) == 1
    _, detection = publisher.messages[0]
    validate_message(detection, "o5-anomaly-classified.schema.json")
    assert detection["payload"]["relatedRuleAlerts"] == ["230"]
    assert {item["signal"] for item in detection["payload"]["indicators"]} == {
        "network_flow",
        "rule_alert",
    }
    assert consumer.committed == [messages[0]]

    window_end = datetime.fromisoformat(
        detection["payload"]["window"]["end"].replace("Z", "+00:00")
    ).timestamp()
    advance_time = window_end + engine.config.window_seconds * engine.allowed_lateness_windows + 0.5
    advance = watermark_message(advance_time, 100, len(messages))
    assert engine.handle_message(advance)
    assert engine.flush() == 0
    assert consumer.committed == [messages[0], messages[-1]]


def test_late_report_survives_watermark_pruning_and_contributes_to_detection():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)

    # The watermark event is 31 seconds (more than three 10-second windows)
    # ahead of the late session. The event report at 65 seconds is exactly at
    # the pruning cutoff and remains available as corroborating evidence.
    assert engine.handle_message(Message(envelope(event(64.5), 0), offset=0))
    assert engine.handle_message(Message(envelope(event(94.5), 1), offset=1))
    assert engine.flush() == 0
    assert publisher.messages == []

    assert engine.handle_message(Message(envelope(session(64, 30), 2), offset=2))
    assert engine.flush() == 1

    assert len(publisher.messages) == 1
    _, detection = publisher.messages[0]
    validate_message(detection, "o5-anomaly-classified.schema.json")
    assert {item["signal"] for item in detection["payload"]["indicators"]} == {
        "network_event",
        "network_flow",
    }


def test_evaluated_session_survives_until_containing_window_leaves_retention():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)

    # Evaluate the session first. At watermark 95 the raw event-time cutoff is
    # 65, but the session at 64 belongs to [60, 70), whose end is still inside
    # the three-window horizon. The later event at 65 must still corroborate it.
    assert engine.handle_message(Message(envelope(session(64, 30), 0), offset=0))
    assert engine.flush() == 0
    assert engine.handle_message(Message(envelope(event(94.5), 1), offset=1))
    assert engine.flush() == 0
    assert publisher.messages == []

    assert engine.handle_message(Message(envelope(event(64.5), 2), offset=2))
    assert engine.flush() == 1

    assert len(publisher.messages) == 1
    _, detection = publisher.messages[0]
    validate_message(detection, "o5-anomaly-classified.schema.json")
    assert {item["signal"] for item in detection["payload"]["indicators"]} == {
        "network_event",
        "network_flow",
    }


def test_streaming_input_scope_filters_events_before_windowing():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher, EngineConfig(scope_protocols=("MODBUS",)))
    messages = input_messages()
    for message in messages:
        assert not engine.handle_message(message)
    assert engine.events == []
    assert engine.flush() == 0
    assert publisher.messages == []
    assert consumer.committed == [messages[-1]]


def test_out_of_scope_reports_advance_evidence_commit_horizon():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(
        consumer,
        publisher,
        EngineConfig(scope_protocols=("OCPP_EXAMPLE",)),
    )
    in_scope_report = session(0, 30)
    in_scope_report[5] = 993
    evidence = Message(envelope(in_scope_report, 0), offset=0)
    advance = watermark_message(BASE + 41, 100, 1)

    assert engine.handle_message(evidence)
    engine.flush()
    assert consumer.committed == []

    # The advancing event has no scoped protocol, but its valid event time
    # still proves that the input stream has moved beyond the evidence horizon.
    assert not engine.handle_message(advance)
    engine.flush()
    assert consumer.committed == [advance]


def test_restart_redelivery_reproduces_deterministic_detection_id():
    messages = input_messages()
    first_consumer = FakeConsumer()
    first_publisher = FakePublisher()
    first_engine = make_engine(first_consumer, first_publisher)
    for message in messages:
        assert first_engine.handle_message(message)
    assert first_engine.flush() == 1
    assert len(first_publisher.messages) == 1
    first_detection = first_publisher.messages[0][1]
    first_detection_id = first_detection["payload"]["detectionId"]
    # Evidence-bearing offsets remain uncommitted, so a restart would redeliver
    # this input rather than permanently losing the window contents.
    assert first_consumer.committed == []

    replay_consumer = FakeConsumer()
    replay_publisher = FakePublisher()
    replay_engine = make_engine(replay_consumer, replay_publisher)
    for message in messages:
        assert replay_engine.handle_message(message)
    assert replay_engine.flush() == 1

    assert len(replay_publisher.messages) == 1
    replay_detection = replay_publisher.messages[0][1]
    validate_message(replay_detection, "o5-anomaly-classified.schema.json")
    assert replay_detection["payload"]["detectionId"] == first_detection_id


def test_publisher_flush_failure_keeps_detection_retryable():
    consumer = FakeConsumer()
    publisher = FailingFlushPublisher()
    engine = make_engine(consumer, publisher)
    messages = input_messages()
    for message in messages:
        assert engine.handle_message(message)

    with pytest.raises(RuntimeError, match="synthetic publisher flush failure"):
        engine.flush()
    assert len(publisher.messages) == 1
    first_detection_id = publisher.messages[0][1]["payload"]["detectionId"]
    assert engine.unevaluated_event_ids
    assert engine.evaluated_fingerprints == {}
    assert consumer.committed == []

    publisher.fail = False
    assert engine.flush() == 1
    assert len(publisher.messages) == 2
    assert publisher.messages[1][1]["payload"]["detectionId"] == first_detection_id


def test_streaming_llm_failure_keeps_window_retryable():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    reasoning = FlakyReasoningClient()
    engine = make_engine(consumer, publisher, reasoning=reasoning)
    messages = input_messages()
    for message in messages:
        assert engine.handle_message(message)

    with pytest.raises(LLMError, match="timed out"):
        engine.flush()
    assert reasoning.calls == 1
    assert publisher.messages == []
    assert engine.unevaluated_event_ids
    assert engine.evaluated_fingerprints == {}
    assert consumer.committed == []

    reasoning.fail = False
    assert engine.flush() == 1
    assert reasoning.calls == 2
    assert len(publisher.messages) == 1
    validate_message(publisher.messages[0][1], "o5-anomaly-classified.schema.json")
    assert engine.unevaluated_event_ids == set()
    assert len(engine.evaluated_fingerprints) == 1


def test_malformed_envelope_is_committed_after_flush_and_dropped():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    bad = Message(b'{"eventType":"MmtReport"')
    assert not engine.handle_message(bad)
    assert engine.malformed_messages == 1
    assert consumer.committed == []
    engine.flush()
    assert consumer.committed == [bad]


def test_schema_invalid_envelope_is_committed_after_flush_and_dropped():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    bad = Message(b'{"eventType":"MmtReport"}')
    assert not engine.handle_message(bad)
    assert engine.malformed_messages == 1
    assert consumer.committed == []
    engine.flush()
    assert consumer.committed == [bad]


def test_short_report_array_is_malformed_and_dropped_without_crashing():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    bad = Message(envelope([1], 0))
    assert not engine.handle_message(bad)
    assert engine.malformed_messages == 1
    assert consumer.committed == []
    engine.flush()
    assert consumer.committed == [bad]


@pytest.mark.parametrize("timestamp_index", [3, 18])
def test_extreme_report_timestamp_is_malformed_and_dropped_without_crashing(timestamp_index):
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    report = session(0, 30)
    report[timestamp_index] = 1e17
    bad = Message(envelope(report, 0))

    assert not engine.handle_message(bad)
    assert engine.malformed_messages == 1
    engine.flush()
    assert consumer.committed == [bad]


def test_nan_flow_start_is_malformed_and_dropped_without_crashing():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    report = session(0, 30)
    report[18] = float("nan")
    bad = Message(envelope(report, 0))

    assert not engine.handle_message(bad)
    assert engine.malformed_messages == 1
    engine.flush()
    assert consumer.committed == [bad]


def test_deeply_nested_report_json_is_malformed_and_dropped_without_crashing():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    nested = "[" * 10000 + "0" + "]" * 10000
    bad = Message(envelope(nested, 0))

    assert not engine.handle_message(bad)
    assert engine.malformed_messages == 1
    engine.flush()
    assert consumer.committed == [bad]


def test_bad_and_duplicate_offsets_wait_for_pending_valid_input():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    first = Message(envelope(session(0, 30), 0), offset=0)
    duplicate = Message(envelope(session(0, 30), 0), offset=2)
    bad = Message(b'{"eventType":"MmtReport"', offset=1)

    assert engine.handle_message(first)
    assert not engine.handle_message(bad)
    assert not engine.handle_message(duplicate)
    assert consumer.committed == []

    engine.flush()
    # The later malformed and duplicate offsets must not implicitly commit the
    # still-needed valid session evidence at offset 0.
    assert consumer.committed == []

    advance = watermark_message(BASE + 41, 100, 3)
    assert engine.handle_message(advance)
    engine.flush()
    # Once the session is outside retention, offset 2 covers offsets 0-2.
    assert consumer.committed == [duplicate]


def test_evidence_offset_waits_at_exact_window_retention_boundary():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    evidence = Message(envelope(session(0, 30), 0), offset=0)
    assert engine.handle_message(evidence)
    engine.flush()

    # The session's newest containing window ends at BASE+10. Exactly at the
    # three-window cutoff that window is still retained, so offset 0 is unsafe.
    assert engine.handle_message(watermark_message(BASE + 40, 100, 1))
    engine.flush()
    assert consumer.committed == []

    assert engine.handle_message(watermark_message(BASE + 40.5, 101, 2))
    engine.flush()
    assert consumer.committed == [evidence]


def test_evidence_offsets_commit_in_order_after_retention_passes():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    evidence = Message(envelope(session(0, 30), 0), offset=0)
    first_advance = watermark_message(BASE + 41, 100, 1)
    second_advance = watermark_message(BASE + 81, 101, 2)

    assert engine.handle_message(evidence)
    engine.flush()
    assert consumer.committed == []

    assert engine.handle_message(first_advance)
    engine.flush()
    # The first advance is itself still-needed evidence, so only offset 0 can
    # be committed; committing offset 1 would move the safe prefix too far.
    assert consumer.committed == [evidence]

    assert engine.handle_message(second_advance)
    engine.flush()
    assert consumer.committed == [evidence, first_advance]


def test_malformed_only_batch_is_committed_by_poll_flush():
    bad = Message(b'{"eventType":"MmtReport"')
    consumer = FakeConsumer([bad])
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)

    assert not engine.poll_once(0)
    assert consumer.committed == [bad]


def test_duplicate_offset_is_committed_once_original_evidence_is_safe():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    original = Message(envelope(session(0, 30), 0), offset=0)
    duplicate = Message(envelope(session(0, 30), 0), offset=1)
    assert engine.handle_message(original)
    assert not engine.handle_message(duplicate)
    assert engine.duplicate_messages == 1
    engine.flush()
    assert consumer.committed == []

    consumer.messages.append(watermark_message(BASE + 41, 100, 2))
    assert engine.poll_once(0)
    assert consumer.committed == [duplicate]


def test_batch_timer_rearms_after_flush(monkeypatch):
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    engine.idle_flush_seconds = 1000.0
    engine.max_batch_seconds = 5.0
    now = [100.0]
    monkeypatch.setattr("secanod_llm_engine.streaming.time.monotonic", lambda: now[0])
    messages = input_messages()

    assert engine.handle_message(messages[0])
    engine.flush()
    assert engine.started_at is None
    assert engine.last_message_at is None

    now[0] = 106.0
    assert engine.handle_message(messages[1])
    assert not engine.flush_due()

    now[0] = 110.9
    assert not engine.flush_due()
    now[0] = 111.0
    assert engine.flush_due()


def test_session_reports_alone_do_not_create_a_detection():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    for index, report in enumerate((session(0, 30), session(2, 42), session(4, 35))):
        assert engine.handle_message(Message(envelope(report, index), offset=index))
    assert engine.flush() == 0
    assert publisher.messages == []


def test_input_dedupe_state_expires_only_behind_retention_cutoff():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    old = Message(envelope(event_at(BASE), 0), offset=0)
    boundary = Message(envelope(event_at(BASE + 30), 1), offset=1)
    beyond = Message(envelope(event_at(BASE + 30.5), 2), offset=2)

    assert engine.handle_message(old)
    engine.flush()
    assert input_id(old) in engine.seen_input_ids

    assert engine.handle_message(boundary)
    engine.flush()
    # Exactly at the three-window horizon the input id is still retained.
    assert input_id(old) in engine.seen_input_ids

    assert engine.handle_message(beyond)
    engine.flush()
    assert input_id(old) not in engine.seen_input_ids
    assert input_id(boundary) in engine.seen_input_ids


def test_window_idempotency_state_expires_only_behind_retention_cutoff():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    for message in heartbeat_messages():
        engine.handle_message(message)
    assert engine.flush() == 1
    assert len(engine.evaluated_fingerprints) == 1
    assert len(engine.published_detection_ids) == 1
    fingerprint, window_end = next(iter(engine.evaluated_fingerprints.items()))
    detection_id = next(iter(engine.published_detection_ids))
    retention_seconds = engine.config.window_seconds * engine.allowed_lateness_windows

    boundary_time = window_end.timestamp() + retention_seconds
    boundary = Message(envelope(event_at(boundary_time), 10), offset=10)
    assert engine.handle_message(boundary)
    assert engine.flush() == 0
    assert fingerprint in engine.evaluated_fingerprints
    assert detection_id in engine.published_detection_ids

    beyond = Message(envelope(event_at(boundary_time + 0.5), 11), offset=11)
    assert engine.handle_message(beyond)
    assert engine.flush() == 0
    assert fingerprint not in engine.evaluated_fingerprints
    assert detection_id not in engine.published_detection_ids
    assert engine.published_detection_ids == {}


def test_flush_commits_only_highest_offset_per_partition():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher, EngineConfig(scope_protocols=("MODBUS",)))
    low0 = Message(envelope(session(0, 30), 0), partition=0, offset=0)
    low1 = Message(envelope(session(1, 31), 1), partition=1, offset=0)
    high0 = Message(envelope(session(2, 32), 2), partition=0, offset=2)
    high1 = Message(envelope(session(3, 33), 3), partition=1, offset=1)
    stale0 = Message(envelope(session(4, 34), 4), partition=0, offset=1)

    for message in (low0, low1, high0, high1, stale0):
        assert not engine.handle_message(message)
    assert engine.flush() == 0

    assert consumer.committed == [high0, high1]


def test_documented_false_positive_feedback_is_counted_and_structured_logged(caplog):
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    message = feedback_message(false_positive_payload())

    with caplog.at_level("INFO", logger="secanod_llm_engine.streaming"):
        assert engine.handle_message(message)

    assert engine.feedback_messages == 1
    assert engine.feedback_malformed_messages == 0
    assert engine.events == []
    record = json.loads(caplog.records[-1].getMessage())
    assert record["event"] == "operator_feedback_received"
    assert record["feedbackId"] == "fb-test-fp"
    assert record["type"] == "false_positive"
    assert record["alertId"] == false_positive_payload()["alertId"]
    assert record["uc"] == "UC5"
    assert record["feedbackMessages"] == 1
    assert "reason" not in record
    assert "operator" not in record
    assert engine.flush() == 0
    assert publisher.messages == []
    assert consumer.committed == [message]


def test_documented_false_negative_feedback_is_counted_and_structured_logged(caplog):
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    message = feedback_message(false_negative_payload(), index=1)

    with caplog.at_level("INFO", logger="secanod_llm_engine.streaming"):
        assert engine.handle_message(message)

    assert engine.feedback_messages == 1
    record = json.loads(caplog.records[-1].getMessage())
    assert record["feedbackId"] == "fb-test-fn"
    assert record["type"] == "false_negative"
    assert record["ruleId"] == "20"
    assert record["entityIp"] == "192.0.2.20"
    assert record["evidenceRef"] == "evidence://synthetic/fn"
    assert engine.events == []


@pytest.mark.parametrize(
    "payload",
    [
        false_positive_payload(type="other"),
        false_positive_payload(reason=""),
        false_negative_payload(
            window={"start": "2023-05-09T00:05:00Z", "end": "2023-05-09T00:00:00Z"}
        ),
        false_negative_payload(window={"start": "not-a-date", "end": "2023-05-09T00:05:00Z"}),
        false_negative_payload(expected={}),
        false_negative_payload(expected={"ruleId": "  "}),
        false_negative_payload(expected={"mitre": "  "}),
        false_negative_payload(expected={"mitre": 42}),
        false_negative_payload(entity="not-an-object"),
        false_negative_payload(entity={"foo": "bar"}),
        false_negative_payload(entity={}),
        false_negative_payload(entity={"ip": 42}),
        false_negative_payload(entity={"ip": "  "}),
        false_negative_payload(entity={"ip": "192.0.2.20", "assetId": ""}),
        false_positive_payload(entity="not-an-object"),
        false_negative_payload(evidenceRef=""),
        false_positive_payload(dataClass="private"),
        # Optional nested objects follow the same contract for false positives.
        false_positive_payload(expected={}),
        false_positive_payload(expected={"ruleId": "  "}),
        false_positive_payload(expected="not-an-object"),
        false_positive_payload(window="not-an-object"),
        false_positive_payload(window={}),
        false_positive_payload(
            window={"start": "2023-05-09T00:05:00Z", "end": "2023-05-09T00:00:00Z"}
        ),
        false_positive_payload(window={"start": "not-a-date", "end": "2023-05-09T00:05:00Z"}),
        # Strict RFC3339 window bounds: no date-only, naive, space-separated
        # or colonless-offset forms, whatever the feedback type.
        false_negative_payload(window={"start": "2023-05-09", "end": "2023-05-09T00:05:00Z"}),
        false_negative_payload(
            window={"start": "2023-05-09T00:00:00", "end": "2023-05-09T00:05:00Z"}
        ),
        false_negative_payload(
            window={"start": "2023-05-09 00:00:00Z", "end": "2023-05-09T00:05:00Z"}
        ),
        false_negative_payload(
            window={"start": "2023-05-09T00:00:00+0000", "end": "2023-05-09T00:05:00Z"}
        ),
        false_negative_payload(
            window={"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00+0000"}
        ),
        false_positive_payload(
            window={"start": "2023-05-09T00:00:00", "end": "2023-05-09T00:05:00Z"}
        ),
    ],
)
def test_malformed_feedback_is_rejected_without_crashing(payload):
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    message = feedback_message(payload)

    assert not engine.handle_message(message)

    assert engine.feedback_messages == 0
    assert engine.feedback_malformed_messages == 1
    assert engine.events == []
    assert engine.flush() == 0
    assert consumer.committed == [message]


def test_non_json_feedback_is_rejected_without_crashing():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    message = Message(b'{"eventType":"AlertFeedbackSubmitted"', topic="secanod.int.feedback")

    assert not engine.handle_message(message)

    assert engine.feedback_malformed_messages == 1
    assert engine.feedback_messages == 0


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-12-06",
        "2026-12-06T01:30:00",
        "2026-12-06 01:30:00Z",
        "2026-12-06T01:30:00+0000",
    ],
)
def test_feedback_envelope_timestamp_requires_strict_rfc3339(timestamp):
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    message = feedback_message(false_positive_payload(), timestamp=timestamp)

    assert not engine.handle_message(message)

    assert engine.feedback_messages == 0
    assert engine.feedback_malformed_messages == 1


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-12-06T01:30:00Z",
        "2026-12-06T01:30:00.000Z",
        "2026-12-06T01:30:00+02:30",
        "2026-12-06T01:30:00.123-05:00",
    ],
)
def test_feedback_envelope_timestamp_accepts_strict_rfc3339(timestamp):
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    message = feedback_message(false_positive_payload(), timestamp=timestamp)

    assert engine.handle_message(message)

    assert engine.feedback_messages == 1
    assert engine.feedback_malformed_messages == 0


def test_false_positive_feedback_accepts_valid_optional_window_and_expected():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    payload = false_positive_payload(
        window={"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"},
        expected={"ruleId": "20", "mitre": "T1498"},
    )

    assert engine.handle_message(feedback_message(payload))

    assert engine.feedback_messages == 1
    assert engine.feedback_malformed_messages == 0


def test_malformed_feedback_warning_never_echoes_payload_values(caplog):
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    payload = false_positive_payload(reason="marker-reason-text", operator="marker-operator-text")
    # A missing required envelope key fails schema validation with the whole
    # instance embedded in the jsonschema error string, including the payload.
    envelope_data = json.loads(feedback_envelope(payload, 0))
    del envelope_data["specVersion"]
    message = Message(
        json.dumps(envelope_data, separators=(",", ":")).encode(),
        topic="secanod.int.feedback",
    )

    with caplog.at_level("WARNING", logger="secanod_llm_engine.streaming"):
        assert not engine.handle_message(message)

    assert engine.feedback_malformed_messages == 1
    warning = caplog.records[-1].getMessage()
    assert "marker-reason-text" not in warning
    assert "marker-operator-text" not in warning
    assert "fb-test-fp" not in warning
    # Enough error class and field metadata is preserved for debugging.
    assert "ValidationError" in warning
    assert "required" in warning


def test_duplicate_feedback_envelope_is_idempotent():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    first = feedback_message(false_positive_payload(), offset=0)
    duplicate = feedback_message(false_positive_payload(), offset=1)

    assert engine.handle_message(first)
    assert not engine.handle_message(duplicate)

    assert engine.feedback_messages == 1
    assert engine.feedback_duplicate_messages == 1
    assert engine.flush() == 0
    assert consumer.committed == [duplicate]


def test_custom_feedback_topic_is_routed_to_feedback_parser(caplog):
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    engine.feedback_topic = "custom.feedback"
    message = feedback_message(false_positive_payload(), topic="custom.feedback")

    with caplog.at_level("INFO", logger="secanod_llm_engine.streaming"):
        assert engine.handle_message(message)

    assert engine.feedback_messages == 1


def test_false_negative_feedback_accepts_asset_id_only_entity():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    message = feedback_message(false_negative_payload(entity={"assetId": "asset-synthetic-1"}))

    assert engine.handle_message(message)

    assert engine.feedback_messages == 1
    assert engine.feedback_malformed_messages == 0


def test_false_negative_feedback_accepts_mitre_only_expected():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    message = feedback_message(false_negative_payload(expected={"mitre": "T1498"}))

    assert engine.handle_message(message)

    assert engine.feedback_messages == 1
    assert engine.feedback_malformed_messages == 0


def test_feedback_does_not_prune_input_dedupe_state_or_watermark():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    old = Message(envelope(event_at(BASE), 0), offset=0)

    assert engine.handle_message(old)
    engine.flush()
    assert input_id(old) in engine.seen_input_ids
    input_watermark = engine.input_time_watermark

    # The documented feedback envelope timestamp (2026-12-06) is years ahead of
    # the synthetic input reports. It must not move the input watermark or
    # prune input dedupe state, otherwise redelivered input would be appended
    # again as duplicate evidence.
    feedback = feedback_message(false_positive_payload(), offset=1)
    assert engine.handle_message(feedback)
    engine.flush()

    assert engine.input_time_watermark == input_watermark
    assert input_id(old) in engine.seen_input_ids
    event_count = len(engine.events)

    redelivered = Message(envelope(event_at(BASE), 0), offset=2)
    assert not engine.handle_message(redelivered)

    assert engine.duplicate_messages == 1
    assert len(engine.events) == event_count


def test_feedback_dedupe_state_expires_behind_feedback_watermark_only():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    start = datetime(2026, 12, 6, 1, 30, tzinfo=UTC)
    retention_seconds = engine.config.window_seconds * engine.allowed_lateness_windows

    def at(offset_seconds):
        return (
            datetime.fromtimestamp(start.timestamp() + offset_seconds, tz=UTC)
            .isoformat()
            .replace("+00:00", "Z")
        )

    first = feedback_message(false_positive_payload(), index=0, offset=0, timestamp=at(0))
    boundary = feedback_message(
        false_positive_payload(), index=1, offset=1, timestamp=at(retention_seconds)
    )
    beyond = feedback_message(
        false_positive_payload(), index=2, offset=2, timestamp=at(retention_seconds + 0.5)
    )

    assert engine.handle_message(first)
    engine.flush()
    assert input_id(first) in engine.seen_feedback_ids
    assert input_id(first) not in engine.seen_input_ids

    duplicate = feedback_message(false_positive_payload(), index=0, offset=3, timestamp=at(0))
    assert not engine.handle_message(duplicate)
    assert engine.feedback_duplicate_messages == 1

    # Exactly at the feedback retention horizon the first id is still retained.
    assert engine.handle_message(boundary)
    engine.flush()
    assert input_id(first) in engine.seen_feedback_ids

    # A newer feedback watermark expires it without touching input dedupe state.
    assert engine.handle_message(beyond)
    engine.flush()
    assert input_id(first) not in engine.seen_feedback_ids
    assert input_id(boundary) in engine.seen_feedback_ids
    assert engine.input_time_watermark is None
    assert engine.seen_input_ids == {}


def test_year_one_feedback_timestamp_survives_flush_and_dedupes():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    timestamp = "0001-01-01T00:00:01Z"
    first = feedback_message(false_positive_payload(), index=0, offset=0, timestamp=timestamp)

    assert engine.handle_message(first)
    assert engine.flush() == 0

    assert engine.feedback_messages == 1
    assert input_id(first) in engine.seen_feedback_ids
    assert consumer.committed == [first]

    duplicate = feedback_message(false_positive_payload(), index=0, offset=1, timestamp=timestamp)
    assert not engine.handle_message(duplicate)
    assert engine.flush() == 0

    assert engine.feedback_messages == 1
    assert engine.feedback_duplicate_messages == 1
    assert input_id(first) in engine.seen_feedback_ids
    assert consumer.committed == [first, duplicate]


def test_input_dedupe_is_not_confused_by_feedback_ids():
    consumer = FakeConsumer()
    publisher = FakePublisher()
    engine = make_engine(consumer, publisher)
    feedback = feedback_message(false_positive_payload(), offset=0)
    assert engine.handle_message(feedback)
    engine.flush()

    # Feedback ids live in separate state: MMT input dedupe and watermark are
    # unchanged, so a same-id input envelope is not mistaken for a duplicate.
    assert engine.seen_input_ids == {}
    assert engine.input_time_watermark is None
