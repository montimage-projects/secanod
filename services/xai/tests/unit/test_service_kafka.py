from __future__ import annotations

import json
import threading
from dataclasses import replace
from pathlib import Path

import confluent_kafka
import pytest

from secanod_xai.bus import InMemoryBus, KafkaPublisher, KafkaPublishError
from secanod_xai.evidence import EvidenceBuilder
from secanod_xai.intake import load_inputs
from secanod_xai.service import (
    KafkaOffsetTracker,
    ReportPublishError,
    XaiService,
    coalesced_commit_messages,
    run_kafka_service,
)

FIXTURES = Path("tests/fixtures")
FLUSH_UNSET = object()


class FakeMessage:
    def __init__(
        self,
        value: bytes | None = None,
        error: str | None = None,
        topic: str = "secanod.int.rule-alerts",
        partition: int = 0,
        offset: int = 0,
    ):
        self._value = value
        self._error = error
        self._topic = topic
        self._partition = partition
        self._offset = offset

    def error(self):
        return self._error

    def value(self):
        return self._value

    def topic(self):
        return self._topic

    def partition(self):
        return self._partition

    def offset(self):
        return self._offset


class FakeConsumer:
    instances: list[FakeConsumer] = []

    def __init__(self, conf):
        self.conf = conf
        self.subscribed: list[str] = []
        self.closed = False
        self.queue: list[object] = []
        self.poll_calls = 0
        self.assignment_partitions: list[object] = []
        self.paused: list[list[object]] = []
        self.resumed: list[list[object]] = []
        self.commits: list[tuple[object, bool]] = []
        FakeConsumer.instances.append(self)

    def subscribe(self, topics):
        self.subscribed = list(topics)
        self.assignment_partitions = [confluent_kafka.TopicPartition(topic, 0) for topic in topics]

    def assignment(self):
        return list(self.assignment_partitions)

    def pause(self, partitions):
        self.paused.append(list(partitions))

    def resume(self, partitions):
        self.resumed.append(list(partitions))

    def commit(self, message=None, asynchronous=True):
        self.commits.append((message, asynchronous))

    def poll(self, timeout):
        self.poll_calls += 1
        item = self.queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self):
        self.closed = True


class FakeProducer:
    instances: list[FakeProducer] = []

    def __init__(self, conf):
        self.conf = conf
        self.produced: list[tuple[str, bytes | None, bytes]] = []
        self.flushes = 0
        self.flush_timeouts: list[object] = []
        self.delivery_errors: list[object] = []
        self.pending_deliveries: list[tuple[object, object | None]] = []
        self.flush_remaining = 0
        FakeProducer.instances.append(self)

    def produce(self, topic, key=None, value=b"", on_delivery=None):
        self.produced.append((topic, key, value))
        error = self.delivery_errors.pop(0) if self.delivery_errors else None
        self.pending_deliveries.append((on_delivery, error))

    def _drain_deliveries(self):
        while self.pending_deliveries:
            callback, error = self.pending_deliveries.pop(0)
            if callback is not None:
                callback(error, object())

    def poll(self, timeout):
        return 0

    def flush(self, timeout=FLUSH_UNSET):
        if timeout is None:
            raise TypeError("must be real number, not NoneType")
        self.flushes += 1
        self.flush_timeouts.append(timeout)
        self._drain_deliveries()
        return self.flush_remaining


@pytest.fixture
def fakes(monkeypatch):
    FakeConsumer.instances.clear()
    FakeProducer.instances.clear()
    monkeypatch.setattr(confluent_kafka, "Consumer", FakeConsumer)
    monkeypatch.setattr(confluent_kafka, "Producer", FakeProducer)
    return FakeConsumer, FakeProducer


def test_coalesced_commit_messages_keep_only_the_newest_offset_per_partition():
    first = FakeMessage(offset=1)
    newest = FakeMessage(offset=5)
    other_partition = FakeMessage(partition=1, offset=2)
    other_topic = FakeMessage(topic="secanod.int.detections", offset=7)

    assert coalesced_commit_messages([first, newest, other_partition, other_topic]) == [
        newest,
        other_partition,
        other_topic,
    ]


def test_coalesced_commit_messages_preserve_messages_without_position_metadata():
    class NoPosition:
        def topic(self):
            return "secanod.int.rule-alerts"

    unpositioned = NoPosition()
    positioned = FakeMessage(offset=3)

    assert coalesced_commit_messages([unpositioned, positioned]) == [unpositioned, positioned]


def test_kafka_publisher_serialises_compact_utf8_json(fakes):
    publisher = KafkaPublisher("127.0.0.1:9")
    publisher.publish("topic", {"text": "é", "n": 1}, key="k")
    publisher.flush(1.0)
    producer = FakeProducer.instances[0]
    assert producer.conf == {"bootstrap.servers": "127.0.0.1:9"}
    assert producer.produced == [("topic", "k", '{"text":"é","n":1}'.encode())]
    assert producer.flushes == 1
    assert producer.flush_timeouts == [1.0]


def test_kafka_publisher_flush_without_timeout_uses_producer_default(fakes):
    publisher = KafkaPublisher("127.0.0.1:9")
    publisher.flush()
    producer = FakeProducer.instances[0]
    assert producer.flushes == 1
    assert producer.flush_timeouts == [FLUSH_UNSET]


def test_kafka_publisher_flush_surfaces_permanent_delivery_callback_errors(fakes):
    publisher = KafkaPublisher("127.0.0.1:9")
    producer = FakeProducer.instances[0]
    producer.delivery_errors.append(confluent_kafka.KafkaError(confluent_kafka.KafkaError.MSG_SIZE_TOO_LARGE))

    publisher.publish("topic", {"n": 1}, key="k")

    with pytest.raises(KafkaPublishError, match="Message size too large"):
        publisher.flush(1.0)


def test_kafka_publisher_flush_rejects_messages_still_in_queue(fakes):
    publisher = KafkaPublisher("127.0.0.1:9")
    producer = FakeProducer.instances[0]
    producer.flush_remaining = 1

    publisher.publish("topic", {"n": 1}, key="k")

    with pytest.raises(KafkaPublishError, match="1 message\\(s\\) undelivered"):
        publisher.flush(1.0)


def test_async_size_delivery_failure_retries_once_with_a_degraded_report(fakes, config):
    publisher = KafkaPublisher("127.0.0.1:9")
    producer = FakeProducer.instances[0]
    producer.delivery_errors.append(confluent_kafka.KafkaError(confluent_kafka.KafkaError.MSG_SIZE_TOO_LARGE))
    service = XaiService(config, publisher=publisher)
    alert = load_inputs([FIXTURES / "d1" / "a1"])[0]

    report = service.process_alert(alert)

    assert len(producer.produced) == 2
    first_report = json.loads(producer.produced[0][2])
    retried_report = json.loads(producer.produced[1][2])
    assert "degraded" not in first_report["payload"]
    assert retried_report["payload"]["degraded"] is True
    assert retried_report["payload"]["reportId"] == report["payload"]["reportId"]
    assert service.degraded_report_count == 1
    assert service.failure_count == 0


def test_async_permanent_delivery_failure_is_raised_counted_and_visible(fakes, config):
    publisher = KafkaPublisher("127.0.0.1:9")
    producer = FakeProducer.instances[0]
    producer.delivery_errors.append(
        confluent_kafka.KafkaError(confluent_kafka.KafkaError.UNKNOWN_TOPIC_OR_PART)
    )
    service = XaiService(config, publisher=publisher)
    alert = load_inputs([FIXTURES / "d1" / "a1"])[0]

    with pytest.raises(ReportPublishError, match="unable to publish XAI report"):
        service.process_alert(alert)

    assert len(producer.produced) == 1
    assert service.failure_count == 1
    assert service.failures[0]["alert_id"] == alert.alert_id
    assert "Kafka delivery failed" in service.failures[0]["error"]


def test_run_kafka_service_processes_valid_messages_and_survives_bad_ones(fakes, config, capsys, monkeypatch):
    cfg = replace(config, kafka=replace(config.kafka, bootstrap_servers="127.0.0.1:9"))
    bundle = next((FIXTURES / "d1" / "a3").glob("*.stix.json")).read_bytes()

    original_init = FakeConsumer.__init__

    def init_with_queue(self, conf):
        original_init(self, conf)
        self.queue = [
            None,
            FakeMessage(error="broker down"),
            FakeMessage(value=bundle),
            FakeMessage(value=b"not json", topic="secanod.int.detections"),
            KeyboardInterrupt(),
        ]

    monkeypatch.setattr(FakeConsumer, "__init__", init_with_queue)
    run_kafka_service(cfg)

    consumer = FakeConsumer.instances[0]
    producer = FakeProducer.instances[0]
    assert consumer.conf["bootstrap.servers"] == "127.0.0.1:9"
    assert consumer.conf["group.id"] == "secanod-xai"
    assert consumer.conf["enable.auto.commit"] is False
    assert consumer.subscribed == ["secanod.int.rule-alerts", "secanod.int.detections"]
    assert consumer.closed is True
    assert len(consumer.commits) == 2
    assert all(asynchronous for _, asynchronous in consumer.commits)
    assert len(producer.produced) == 1
    topic, key, value = producer.produced[0]
    report = json.loads(value)
    assert topic == "secanod.int.xai"
    assert key == report["payload"]["reportId"]
    assert report["payload"]["alertRef"] == json.loads(bundle)["id"]
    assert producer.flushes == 1
    err = capsys.readouterr().err
    assert "secanod-xai: kafka error: broker down" in err
    assert "secanod-xai: dropped message on secanod.int.detections:" in err
    assert "secanod-xai: dropped message on secanod.int.rule-alerts" not in err
    assert "must be real number, not NoneType" not in err


def test_run_kafka_service_keeps_polling_while_report_generation_is_slow(fakes, config, monkeypatch):
    cfg = replace(
        config,
        kafka=replace(config.kafka, bootstrap_servers="127.0.0.1:9", report_workers=1),
    )
    bundle = next((FIXTURES / "d1" / "a3").glob("*.stix.json")).read_bytes()
    started_processing = threading.Event()
    release_processing = threading.Event()
    polling_continued = threading.Event()
    original_init = FakeConsumer.__init__
    original_process = XaiService.process_alert

    def init_with_controlled_poll(self, conf):
        original_init(self, conf)
        self.pending_message = FakeMessage(value=bundle)

    def controlled_poll(self, timeout):
        self.poll_calls += 1
        if self.poll_calls >= 3:
            polling_continued.set()
        if self.pending_message is not None:
            message = self.pending_message
            self.pending_message = None
            return message
        if release_processing.is_set():
            raise KeyboardInterrupt
        return None

    def slow_process(self, alert, index=None):
        started_processing.set()
        assert release_processing.wait(2)
        return original_process(self, alert, index)

    monkeypatch.setattr(FakeConsumer, "__init__", init_with_controlled_poll)
    monkeypatch.setattr(FakeConsumer, "poll", controlled_poll)
    monkeypatch.setattr(XaiService, "process_alert", slow_process)
    errors: list[BaseException] = []

    def run():
        try:
            run_kafka_service(cfg)
        except BaseException as exc:  # pragma: no cover - reported by the join assertion
            errors.append(exc)

    service_thread = threading.Thread(target=run, daemon=True)
    service_thread.start()
    try:
        assert started_processing.wait(2)
        assert polling_continued.wait(1), "consumer stopped polling while report generation was blocked"
    finally:
        release_processing.set()
        service_thread.join(2)
    assert not service_thread.is_alive()
    assert errors == []


def test_run_kafka_service_pauses_for_backpressure_and_commits_only_after_handling(
    fakes, config, monkeypatch
):
    cfg = replace(config, kafka=replace(config.kafka, bootstrap_servers="127.0.0.1:9"))
    bundle = next((FIXTURES / "d1" / "a3").glob("*.stix.json")).read_bytes()
    started_processing = threading.Event()
    release_processing = threading.Event()
    all_processed = threading.Event()
    pause_seen = threading.Event()
    original_init = FakeConsumer.__init__
    original_pause = FakeConsumer.pause
    original_process = XaiService.process_alert

    def init_with_messages(self, conf):
        original_init(self, conf)
        self.pending_messages = [FakeMessage(value=bundle, offset=offset) for offset in range(3)]

    def controlled_poll(self, timeout):
        self.poll_calls += 1
        if self.pending_messages:
            return self.pending_messages.pop(0)
        if all_processed.is_set():
            raise KeyboardInterrupt
        return None

    def observing_pause(self, partitions):
        original_pause(self, partitions)
        pause_seen.set()

    processed = 0

    def blocking_first_process(self, alert, index=None):
        nonlocal processed
        if processed == 0:
            started_processing.set()
            assert release_processing.wait(2)
        report = original_process(self, alert, index)
        processed += 1
        if processed == 3:
            all_processed.set()
        return report

    monkeypatch.setattr(FakeConsumer, "__init__", init_with_messages)
    monkeypatch.setattr(FakeConsumer, "poll", controlled_poll)
    monkeypatch.setattr(FakeConsumer, "pause", observing_pause)
    monkeypatch.setattr(XaiService, "process_alert", blocking_first_process)
    errors: list[BaseException] = []

    def run():
        try:
            run_kafka_service(cfg)
        except BaseException as exc:  # pragma: no cover - reported by the join assertion
            errors.append(exc)

    service_thread = threading.Thread(target=run, daemon=True)
    service_thread.start()
    try:
        assert started_processing.wait(2)
        assert pause_seen.wait(2)
    finally:
        release_processing.set()
        service_thread.join(2)

    consumer = FakeConsumer.instances[0]
    assert not service_thread.is_alive()
    assert errors == []
    assert consumer.paused == [consumer.assignment_partitions]
    assert consumer.resumed == [consumer.assignment_partitions]
    assert 1 <= len(consumer.commits) <= 3
    assert all(asynchronous for _, asynchronous in consumer.commits)
    assert max(message.offset() for message, _ in consumer.commits) == 2


def test_run_kafka_service_resumes_reassigned_partitions_after_rebalance(fakes, config, monkeypatch):
    cfg = replace(
        config,
        kafka=replace(config.kafka, bootstrap_servers="127.0.0.1:9", report_workers=1),
    )
    bundle = next((FIXTURES / "d1" / "a3").glob("*.stix.json")).read_bytes()
    started_processing = threading.Event()
    release_processing = threading.Event()
    all_processed = threading.Event()
    pause_seen = threading.Event()
    reassigned = threading.Event()
    resume_after_reassignment = threading.Event()
    rebalance_empty = threading.Event()
    end_service = threading.Event()
    original_init = FakeConsumer.__init__
    original_assignment = FakeConsumer.assignment
    original_pause = FakeConsumer.pause
    original_resume = FakeConsumer.resume
    original_process = XaiService.process_alert

    def init_with_messages(self, conf):
        original_init(self, conf)
        self.pending_messages = [FakeMessage(value=bundle) for _ in range(3)]

    def controlled_poll(self, timeout):
        self.poll_calls += 1
        if self.pending_messages:
            return self.pending_messages.pop(0)
        if end_service.is_set():
            raise KeyboardInterrupt
        return None

    def controlled_assignment(self):
        if rebalance_empty.is_set() and not reassigned.is_set():
            return []
        return original_assignment(self)

    def observing_pause(self, partitions):
        original_pause(self, partitions)
        pause_seen.set()

    def observing_resume(self, partitions):
        original_resume(self, partitions)
        if reassigned.is_set():
            resume_after_reassignment.set()

    processed = 0

    def blocking_first_process(self, alert, index=None):
        nonlocal processed
        if processed == 0:
            started_processing.set()
            assert release_processing.wait(2)
        report = original_process(self, alert, index)
        processed += 1
        if processed == 3:
            all_processed.set()
        return report

    monkeypatch.setattr(FakeConsumer, "__init__", init_with_messages)
    monkeypatch.setattr(FakeConsumer, "poll", controlled_poll)
    monkeypatch.setattr(FakeConsumer, "assignment", controlled_assignment)
    monkeypatch.setattr(FakeConsumer, "pause", observing_pause)
    monkeypatch.setattr(FakeConsumer, "resume", observing_resume)
    monkeypatch.setattr(XaiService, "process_alert", blocking_first_process)
    errors: list[BaseException] = []

    def run():
        try:
            run_kafka_service(cfg)
        except BaseException as exc:  # pragma: no cover - reported by the join assertion
            errors.append(exc)

    service_thread = threading.Thread(target=run, daemon=True)
    service_thread.start()
    try:
        assert started_processing.wait(2)
        assert pause_seen.wait(2)
        rebalance_empty.set()
        release_processing.set()
        assert all_processed.wait(2)
        reassigned.set()
        assert resume_after_reassignment.wait(2), "re-assigned partitions were never resumed"
    finally:
        end_service.set()
        release_processing.set()
        service_thread.join(2)

    consumer = FakeConsumer.instances[0]
    assert not service_thread.is_alive()
    assert errors == []
    assert consumer.paused == [consumer.assignment_partitions]
    assert consumer.resumed == [consumer.assignment_partitions]


def test_run_kafka_service_does_not_commit_when_report_publication_fails(fakes, config, monkeypatch):
    cfg = replace(config, kafka=replace(config.kafka, bootstrap_servers="127.0.0.1:9"))
    bundle = next((FIXTURES / "d1" / "a3").glob("*.stix.json")).read_bytes()
    original_init = FakeConsumer.__init__

    def init_with_queue(self, conf):
        original_init(self, conf)
        self.queue = [FakeMessage(value=bundle), KeyboardInterrupt()]

    def failing_process(self, alert, index=None):
        raise ReportPublishError("broker unavailable")

    monkeypatch.setattr(FakeConsumer, "__init__", init_with_queue)
    monkeypatch.setattr(XaiService, "process_alert", failing_process)

    run_kafka_service(cfg)

    assert FakeConsumer.instances[0].commits == []


def test_run_kafka_service_closes_consumer_on_unexpected_error(fakes, config, monkeypatch):
    original_init = FakeConsumer.__init__

    def init_with_queue(self, conf):
        original_init(self, conf)
        self.queue = [RuntimeError("poll failed")]

    monkeypatch.setattr(FakeConsumer, "__init__", init_with_queue)
    with pytest.raises(RuntimeError, match="poll failed"):
        run_kafka_service(config)
    assert FakeConsumer.instances[0].closed is True


def test_process_alerts_flushes_a_publisher_that_supports_it(config):
    class FlushingBus:
        def __init__(self):
            self.messages: list[dict] = []
            self.flushed = 0

        def publish(self, topic, message, key=None):
            self.messages.append(message)

        def flush(self):
            self.flushed += 1

    from secanod_xai.intake import load_inputs

    bus = FlushingBus()
    reports = XaiService(config, publisher=bus).process_alerts(load_inputs([FIXTURES / "d1" / "a1"]))
    assert len(bus.messages) == len(reports) == 2
    assert bus.flushed == 1


def test_kafka_offset_tracker_commits_only_contiguous_successes():
    messages = [FakeMessage(value=b"{}", offset=offset) for offset in range(3)]
    tracker = KafkaOffsetTracker()
    for message in messages:
        tracker.observe(message)

    assert tracker.record_success(messages[0]) is messages[0]
    assert tracker.record_success(messages[2]) is None
    assert tracker.record_success(messages[1]) is messages[2]


def test_kafka_offset_tracker_holds_later_offsets_after_a_missing_position():
    missing, later = FakeMessage(value=b"{}", offset=0), FakeMessage(value=b"{}", offset=1)
    tracker = KafkaOffsetTracker()
    tracker.observe(missing)
    tracker.observe(later)

    assert tracker.record_success(later) is None

    tracker.record_failure(missing)
    assert tracker.record_success(later) is None


def test_run_kafka_service_uses_parallel_report_workers(fakes, config, monkeypatch):
    cfg = replace(
        config,
        kafka=replace(
            config.kafka,
            bootstrap_servers="127.0.0.1:9",
            processing_queue_size=3,
            report_workers=3,
        ),
    )
    paths = [next((FIXTURES / "d1" / name).glob("*.stix.json")) for name in ("a1", "a2", "a3")]
    original_init = FakeConsumer.__init__
    original_process = XaiService.process_alert
    entered = 0
    active = 0
    max_active = 0
    counter_lock = threading.Lock()
    all_entered = threading.Event()
    release = threading.Event()
    end_service = threading.Event()

    def init_with_messages(self, conf):
        original_init(self, conf)
        self.pending_messages = [
            FakeMessage(value=path.read_bytes(), offset=offset) for offset, path in enumerate(paths)
        ]

    def controlled_poll(self, timeout):
        if self.pending_messages:
            return self.pending_messages.pop(0)
        if end_service.is_set():
            raise KeyboardInterrupt
        return None

    def observing_process(self, alert, index=None):
        nonlocal entered, active, max_active
        with counter_lock:
            entered += 1
            active += 1
            max_active = max(max_active, active)
            if entered == 3:
                all_entered.set()
        assert release.wait(2)
        try:
            return original_process(self, alert, index)
        finally:
            with counter_lock:
                active -= 1
            if entered == 3:
                end_service.set()

    monkeypatch.setattr(FakeConsumer, "__init__", init_with_messages)
    monkeypatch.setattr(FakeConsumer, "poll", controlled_poll)
    monkeypatch.setattr(XaiService, "process_alert", observing_process)
    errors = []

    def run():
        try:
            run_kafka_service(cfg)
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    service_thread = threading.Thread(target=run, daemon=True)
    service_thread.start()
    try:
        assert all_entered.wait(2), "three reports did not enter processing concurrently"
        assert max_active == 3
        release.set()
        service_thread.join(2)
    finally:
        release.set()
        end_service.set()
        service_thread.join(2)
    assert not service_thread.is_alive()
    assert errors == []


def test_llm_requests_are_bounded_independently_of_report_workers(config, monkeypatch):
    cfg = replace(
        config,
        mode="llm",
        llm=replace(config.llm, max_concurrent_requests=2),
    )
    alert = load_inputs(["tests/fixtures/d1/a3"])[0]
    service = XaiService(cfg, publisher=InMemoryBus())
    pair_ready = threading.Event()
    release = threading.Event()
    state_lock = threading.Lock()
    entered = 0
    active = 0
    max_active = 0

    def bounded_generate(self, alert, evidence, template_elements, root_cause):
        nonlocal entered, active, max_active
        with state_lock:
            entered += 1
            active += 1
            max_active = max(max_active, active)
            if entered == 2:
                pair_ready.set()
        if entered <= 2:
            assert release.wait(2)
        with state_lock:
            active -= 1
        return {}

    monkeypatch.setattr("secanod_xai.llm.LLMGenerator.generate", bounded_generate)
    errors = []

    def process():
        try:
            service.process_alert(alert)
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=process) for _ in range(3)]
    for thread in threads:
        thread.start()
    try:
        assert pair_ready.wait(2), "two LLM calls did not overlap"
        assert max_active == 2
    finally:
        release.set()
    for thread in threads:
        thread.join(2)
    assert all(not thread.is_alive() for thread in threads)
    assert errors == []
    assert max_active <= 2


def test_parallel_reports_keep_serial_input_visibility(fakes, config, monkeypatch):
    cfg = replace(
        config,
        kafka=replace(
            config.kafka,
            bootstrap_servers="127.0.0.1:9",
            processing_queue_size=2,
            report_workers=2,
        ),
    )
    first_path = FIXTURES / "d1" / "a3" / "heartbeat-flood-rule230.stix.json"
    second_path = FIXTURES / "d1" / "a1" / "arp-conflict-rule4.stix.json"
    first_id = json.loads(first_path.read_text())["id"]
    second_id = json.loads(second_path.read_text())["id"]
    first_waiting = threading.Event()
    second_indexed = threading.Event()
    end_service = threading.Event()
    original_init = FakeConsumer.__init__
    original_build = EvidenceBuilder.build

    def init_with_messages(self, conf):
        original_init(self, conf)
        self.pending_messages = [
            FakeMessage(value=first_path.read_bytes(), offset=0),
            FakeMessage(value=second_path.read_bytes(), offset=1),
        ]

    def controlled_poll(self, timeout):
        if self.pending_messages:
            return self.pending_messages.pop(0)
        if end_service.is_set():
            raise KeyboardInterrupt
        return None

    built = 0
    build_lock = threading.Lock()

    def controlled_build(self, alert, index):
        nonlocal built
        if alert.alert_id == first_id:
            first_waiting.set()
            assert second_indexed.wait(2)
        elif alert.alert_id == second_id:
            second_indexed.set()
        try:
            return original_build(self, alert, index)
        finally:
            with build_lock:
                built += 1
                if built == 2:
                    end_service.set()

    monkeypatch.setattr(FakeConsumer, "__init__", init_with_messages)
    monkeypatch.setattr(FakeConsumer, "poll", controlled_poll)
    monkeypatch.setattr(EvidenceBuilder, "build", controlled_build)
    errors = []

    def run():
        try:
            run_kafka_service(cfg)
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    service_thread = threading.Thread(target=run, daemon=True)
    service_thread.start()
    try:
        assert first_waiting.wait(2) or second_indexed.wait(2)
        assert second_indexed.wait(2)
        service_thread.join(4)
    finally:
        end_service.set()
        service_thread.join(2)

    assert not service_thread.is_alive()
    assert errors == []
    reports = {
        json.loads(value)["payload"]["alertRef"]: json.loads(value)["payload"]
        for _, _, value in FakeProducer.instances[0].produced
    }
    assert second_id not in reports[first_id]["elements"]["relatedAlerts"]
    assert first_id in reports[second_id]["elements"]["relatedAlerts"]
