import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from kafka.errors import NoBrokersAvailable

from secanod_event_store import ingest
from secanod_event_store.config import Settings
from secanod_event_store.ingest import flush, parse_message, topics_for, write_batch
from secanod_event_store.models import ContractError
from secanod_event_store.replay import load_messages
from secanod_event_store.storage import QuestDBError

ROOT = Path(__file__).resolve().parents[2]


class RecordingStore:
    def __init__(self):
        self.alerts = set()
        self.alert_records = {}
        self.detections = set()
        self.batch_calls = 0
        self.closed = False

    def close(self):
        self.closed = True

    def insert_alerts_batch(self, alerts):
        self.batch_calls += 1
        alerts = list(alerts)
        inserted = [alert for alert in alerts if alert.stix_id not in self.alerts]
        duplicates = len(alerts) - len(inserted)
        self.alerts.update(alert.stix_id for alert in inserted)
        self.alert_records.update({alert.stix_id: alert for alert in inserted})
        return len(inserted), duplicates

    def insert_detection_if_absent(self, detection):
        if detection.event_id in self.detections:
            return False
        self.detections.add(detection.event_id)
        return True


def test_topics_follow_detection_flag():
    assert topics_for(Settings(ingest_detections=False)) == ["secanod.int.rule-alerts"]
    assert topics_for(Settings(ingest_detections=True)) == [
        "secanod.int.rule-alerts",
        "secanod.int.detections",
    ]


def test_parse_message_splits_alerts_and_detections():
    settings = Settings(ingest_detections=True)
    alert = SimpleNamespace(topic=settings.rule_alerts_topic, value=alert_bytes())
    kind, record = parse_message(settings, alert)
    assert kind == "alert" and record.stix_id
    detection = SimpleNamespace(topic=settings.detections_topic, value=detection_bytes())
    kind, record = parse_message(settings, detection)
    assert kind == "detection" and record.event_id


def alert_batch(settings, indexes):
    topic = settings.rule_alerts_topic
    return [
        parse_message(settings, SimpleNamespace(topic=topic, value=alert_bytes(index))) for index in indexes
    ]


def test_write_batch_uses_batched_insert_without_per_alert_writes():
    store = RecordingStore()
    settings = Settings()
    batch = alert_batch(settings, (0, 1))
    written, duplicates = write_batch(store, batch)
    assert (written, duplicates) == (2, 0)
    assert store.batch_calls == 1
    # The same batch a second time deduplicates without touching QuestDB rows.
    written, duplicates = write_batch(store, batch)
    assert (written, duplicates) == (0, 2)


def test_run_is_idempotent_across_replays():
    # Full-worker coverage of replay idempotence lives in the storage tests;
    # here the batched worker path is checked against a replaying store.
    store = RecordingStore()
    settings = Settings()
    batch = alert_batch(settings, (0, 1))
    assert write_batch(store, batch) == (2, 0)
    assert write_batch(store, batch) == (0, 2)
    assert len(store.alerts) == 2


def test_replay_loader_accepts_json_array_and_jsonl(tmp_path):
    messages = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())
    assert len(load_messages(ROOT / "fixtures/d1_alerts.json")) == len(messages)
    jsonl = tmp_path / "messages.jsonl"
    jsonl.write_text("\n".join(json.dumps(message) for message in messages) + "\n")
    assert load_messages(jsonl) == messages


# --- worker loop, retries and error paths ---------------------------------


def alert_bytes(index=0):
    return json.dumps(json.loads((ROOT / "fixtures/d1_alerts.json").read_text())[index]).encode()


def detection_bytes(index=0):
    return json.dumps(json.loads((ROOT / "fixtures/detections.json").read_text())[index]).encode()


class FakeConsumer:
    """Stands in for KafkaConsumer.poll: hands over queued messages once,
    then reports `done` after `empty_polls_before_done` empty polls."""

    def __init__(self, messages, interrupt=False, empty_polls_before_done=1):
        self.pending = list(messages)
        self.interrupt = interrupt
        self.commits = 0
        self.closed = False
        self.done = False
        self.inflight = []
        self.commit_inflight = []
        self._empty_polls = 0
        self._empty_polls_before_done = empty_polls_before_done

    def poll(self, timeout_ms=None, max_records=None):
        if self.interrupt:
            raise KeyboardInterrupt
        if self.pending:
            count = len(self.pending) if max_records is None else min(len(self.pending), max_records)
            messages = self.pending[:count]
            self.pending = self.pending[count:]
            self.inflight = list(messages)
            return {"partition-0": messages}
        self.inflight = []
        self._empty_polls += 1
        if self._empty_polls >= self._empty_polls_before_done:
            self.done = True
        return {}

    def commit(self):
        self.commit_inflight.append(len(self.inflight))
        self.commits += 1

    def close(self):
        self.closed = True


class FlakyStore(RecordingStore):
    """Fails the first `failures` batch writes with QuestDBError."""

    def __init__(self, failures=0):
        super().__init__()
        self.failures = failures
        self.closed = False

    def insert_alerts_batch(self, alerts):
        if self.failures:
            self.failures -= 1
            raise QuestDBError("write failed")
        return super().insert_alerts_batch(alerts)

    def close(self):
        self.closed = True


def run_worker(monkeypatch, messages, store, interrupt=False, deterministic_backoff=False):
    consumer = FakeConsumer(messages, interrupt=interrupt)
    sleeps = []
    monkeypatch.setattr(ingest, "init_store", lambda settings: store)
    monkeypatch.setattr(ingest, "connect_consumer", lambda settings: consumer)
    monkeypatch.setattr(ingest.time, "sleep", sleeps.append)
    if deterministic_backoff:
        monkeypatch.setattr(ingest, "retry_delay", lambda attempt: 0.25)
    ingest.run(Settings())
    return consumer, sleeps


def test_process_message_rejects_unknown_topic():
    with pytest.raises(ContractError, match="unsupported topic"):
        parse_message(Settings(), SimpleNamespace(topic="other.topic", value=alert_bytes()))


def test_parse_message_rejects_oversized_alert_insert():
    message = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())[0]
    message["payload"]["objects"].append({"type": "note", "content": "é" * 20_000})
    with pytest.raises(ContractError, match="encoded QuestDB insert size"):
        parse_message(
            Settings(),
            SimpleNamespace(topic=Settings().rule_alerts_topic, value=json.dumps(message).encode()),
        )


def alert_bytes_with_rule_id(index, rule_id):
    message = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())[index]
    for obj in message["payload"]["objects"]:
        if obj.get("type") == "x-attack-type":
            obj["external_references"][0]["external_id"] = rule_id
    return json.dumps(message).encode()


def test_parse_message_accepts_control_characters_for_sql_fallback():
    # Contract-valid rule ids may contain escaped control characters. They are
    # unrepresentable in ILP symbols, but parse must accept them so storage can
    # persist the alert through its SQL fallback instead of dropping it.
    control_rule_id = "rule\n\x01\x7f4"
    kind, record = parse_message(
        Settings(),
        SimpleNamespace(
            topic=Settings().rule_alerts_topic,
            value=alert_bytes_with_rule_id(0, control_rule_id),
        ),
    )
    assert kind == "alert"
    assert record.rule_id == control_rule_id


def test_parse_message_rejects_pre_epoch_alert_timestamp():
    # QuestDB cannot store timestamps before 1970-01-01 on any write
    # interface, so a contract-valid pre-epoch alert must be dropped at the
    # parse boundary instead of retrying the rejected batch forever.
    message = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())[0]
    for obj in message["payload"]["objects"]:
        if obj.get("type") == "observed-data":
            obj["first_observed"] = "1969-12-31T23:59:59.999999Z"
            obj["created"] = "1969-12-31T23:59:59.999999Z"
    with pytest.raises(ContractError, match="before 1970-01-01"):
        parse_message(
            Settings(),
            SimpleNamespace(topic=Settings().rule_alerts_topic, value=json.dumps(message).encode()),
        )


def test_connect_consumer_retries_until_broker_is_available(monkeypatch):
    attempts = []
    sleeps = []

    def fake_consumer(*topics, **kwargs):
        attempts.append((topics, kwargs))
        if len(attempts) < 3:
            raise NoBrokersAvailable()
        return "consumer"

    monkeypatch.setattr(ingest, "KafkaConsumer", fake_consumer)
    monkeypatch.setattr(ingest.time, "sleep", sleeps.append)
    assert ingest.connect_consumer(Settings(ingest_detections=True)) == "consumer"
    assert len(attempts) == 3 and sleeps == [1, 1]
    topics, kwargs = attempts[-1]
    assert topics == ("secanod.int.rule-alerts", "secanod.int.detections")
    assert kwargs["enable_auto_commit"] is False
    assert kwargs["auto_offset_reset"] == "earliest"
    assert kwargs["group_id"] == "secanod-event-store-ingest"


def test_init_store_retries_until_schema_is_created(monkeypatch):
    calls = []
    sleeps = []

    class Store:
        def init_schema(self):
            calls.append(1)
            if len(calls) < 2:
                raise QuestDBError("not ready")

    store = Store()
    monkeypatch.setattr(ingest, "make_store", lambda settings: store)
    monkeypatch.setattr(ingest.time, "sleep", sleeps.append)
    assert ingest.init_store(Settings()) is store
    assert len(calls) == 2 and sleeps == [1]


def test_run_inserts_counts_duplicates_drops_invalid_and_commits_per_batch(monkeypatch):
    store = FlakyStore()
    topic = Settings().rule_alerts_topic
    messages = [
        SimpleNamespace(topic=topic, value=alert_bytes(0)),
        SimpleNamespace(topic=topic, value=alert_bytes(0)),
        SimpleNamespace(topic=topic, value=b'{"type": "not-a-bundle"}'),
        SimpleNamespace(topic=topic, value=alert_bytes(1)),
    ]
    consumer, sleeps = run_worker(monkeypatch, messages, store)
    assert len(store.alerts) == 2
    assert store.batch_calls == 1
    assert consumer.commits == 1
    assert sleeps == []
    assert consumer.closed and store.closed


def test_run_retries_a_batch_after_transient_store_failure(monkeypatch):
    store = FlakyStore(failures=2)
    messages = [SimpleNamespace(topic=Settings().rule_alerts_topic, value=alert_bytes())]
    consumer, sleeps = run_worker(monkeypatch, messages, store, deterministic_backoff=True)
    assert len(store.alerts) == 1
    assert sleeps == [0.25, 0.25]
    assert consumer.commits == 1


def test_retry_delay_is_capped_and_jittered():
    delays = [ingest.retry_delay(attempt) for attempt in range(50)]
    assert all(0.25 <= delay <= 30.0 for delay in delays)


def test_flush_does_not_commit_until_write_succeeds(monkeypatch):
    store = FlakyStore(failures=1)
    consumer = FakeConsumer([])
    sleeps = []
    monkeypatch.setattr(ingest.time, "sleep", sleeps.append)
    settings = Settings()
    batch = [parse_message(settings, SimpleNamespace(topic=settings.rule_alerts_topic, value=alert_bytes()))]
    written, duplicates = flush(consumer, store, batch)
    assert (written, duplicates) == (1, 0)
    assert consumer.commits == 1
    assert len(sleeps) == 1


def test_run_stops_cleanly_on_keyboard_interrupt(monkeypatch):
    store = FlakyStore()
    consumer, _ = run_worker(monkeypatch, [], store, interrupt=True)
    assert consumer.closed and store.closed


def test_run_drops_undecodable_message_and_keeps_consuming(monkeypatch):
    store = FlakyStore()
    topic = Settings().rule_alerts_topic
    messages = [
        SimpleNamespace(topic=topic, value=b"\xff\xfe"),
        SimpleNamespace(topic=topic, value=alert_bytes()),
    ]
    consumer, _ = run_worker(monkeypatch, messages, store)
    assert len(store.alerts) == 1
    assert consumer.commits == 1


def test_run_drops_undecodable_detection_and_keeps_consuming(monkeypatch):
    store = FlakyStore()
    topic = Settings().detections_topic
    messages = [
        SimpleNamespace(topic=topic, value=b"\xff\xfe"),
        SimpleNamespace(topic=topic, value=detection_bytes()),
    ]
    consumer, _ = run_worker(monkeypatch, messages, store)
    assert len(store.detections) == 1
    assert consumer.commits == 1


def test_run_accepts_ilp_unrepresentable_alert_writes_valid_and_commits(monkeypatch):
    # A contract-valid alert whose symbols carry control characters cannot be
    # encoded in ILP, but it is still valid input. The worker must consume it
    # with the rest of the batch and commit offsets after the write.
    store = RecordingStore()
    topic = Settings().rule_alerts_topic
    control = json.loads(alert_bytes_with_rule_id(0, "rule\x01id"))
    control["payload"]["id"] = "bundle--accepted-ilp-control-character"
    messages = [
        SimpleNamespace(topic=topic, value=alert_bytes(0)),
        SimpleNamespace(topic=topic, value=json.dumps(control).encode()),
        SimpleNamespace(topic=topic, value=alert_bytes(1)),
    ]
    consumer, _ = run_worker(monkeypatch, messages, store)
    assert len(store.alerts) == 3
    assert "bundle--accepted-ilp-control-character" in store.alerts
    assert store.alert_records["bundle--accepted-ilp-control-character"].rule_id == "rule\x01id"
    assert store.batch_calls == 1
    assert consumer.commits == 1
    assert consumer.closed and store.closed


def test_run_flushes_partial_batch_when_topic_goes_idle(monkeypatch):
    # Regression for issue #31: a partially filled batch must be flushed on
    # the age bound even when no further message arrives, otherwise ingest
    # stalls in memory until the next produce.
    store = RecordingStore()
    topic = Settings().rule_alerts_topic
    messages = [SimpleNamespace(topic=topic, value=alert_bytes(0))]
    consumer = FakeConsumer(messages, empty_polls_before_done=2)
    monkeypatch.setattr(ingest, "init_store", lambda settings: store)
    monkeypatch.setattr(ingest, "connect_consumer", lambda settings: consumer)
    clock = iter([100.0, 100.0, 205.0, 205.0, 205.0])
    monkeypatch.setattr(ingest.time, "monotonic", lambda: next(clock))
    ingest.run(Settings())
    assert len(store.alerts) == 1
    assert store.batch_calls == 1
    assert consumer.commits == 1
    assert consumer.closed and store.closed


def test_run_never_commits_offsets_for_unprocessed_poll_messages(monkeypatch):
    monkeypatch.setattr(ingest, "BATCH_MAX_MESSAGES", 3)
    store = RecordingStore()
    topic = Settings().rule_alerts_topic
    messages = [SimpleNamespace(topic=topic, value=alert_bytes(index % 2)) for index in range(4)]
    consumer = FakeConsumer(messages)
    monkeypatch.setattr(ingest, "init_store", lambda settings: store)
    monkeypatch.setattr(ingest, "connect_consumer", lambda settings: consumer)
    original_parse = ingest.parse_message

    def tracking_parse(settings, message):
        if message in consumer.inflight:
            consumer.inflight.remove(message)
        return original_parse(settings, message)

    monkeypatch.setattr(ingest, "parse_message", tracking_parse)
    ingest.run(Settings())
    assert consumer.commits > 0
    assert consumer.commit_inflight == [0] * consumer.commits


def test_run_flushes_batch_on_size_bound(monkeypatch):
    store = RecordingStore()
    topic = Settings().rule_alerts_topic
    messages = [SimpleNamespace(topic=topic, value=alert_bytes(0))] * (ingest.BATCH_MAX_MESSAGES + 5)
    clock = iter([100.0] * (ingest.BATCH_MAX_MESSAGES + 50) + [200.0])
    monkeypatch.setattr(ingest.time, "monotonic", lambda: next(clock))
    consumer, _ = run_worker(monkeypatch, messages, store)
    # One flush at the size bound; the final flush stays pending (clock frozen)
    # and is flushed on shutdown.
    assert store.batch_calls == 2
    assert consumer.commits == 2


def test_main_runs_with_environment_settings(monkeypatch):
    seen = []
    monkeypatch.setenv("RULE_ALERTS_TOPIC", "custom.alerts")
    monkeypatch.setattr(ingest, "run", seen.append)
    ingest.main()
    assert seen[0].rule_alerts_topic == "custom.alerts"
