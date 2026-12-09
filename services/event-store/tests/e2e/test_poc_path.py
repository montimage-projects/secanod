import io
import json
import subprocess
import sys
import time
import uuid
from collections import Counter
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pyarrow.parquet as pq
import pytest
from kafka import KafkaProducer

from secanod_event_store.retention import parse_retention_policy
from secanod_event_store.storage import QuestDBClient, QuestDBEventStore, sql_string, sql_timestamp
from tests.stubs.sibling_clients import EngineClientStub, GatewayClientStub, XaiClientStub

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "docker-compose.yml")]
API_URL = "http://127.0.0.1:19120"
KAFKA_SERVERS = "127.0.0.1:19123"
ALERTS_TOPIC = "secanod.int.rule-alerts"
DETECTIONS_TOPIC = "secanod.int.detections"


def run_compose(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(COMPOSE + list(args), check=check, text=True, capture_output=True)


def wait_for(check, description: str, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
        except Exception as exc:
            last_error = exc
        time.sleep(0.25)
    detail = f": {last_error}" if last_error else ""
    raise AssertionError(f"timed out waiting for {description}{detail}")


def api_get(path: str, **params):
    response = httpx.get(API_URL + path, params=params, timeout=5)
    response.raise_for_status()
    return response.json()


def produce(messages: list[dict], topic: str) -> None:
    producer = KafkaProducer(
        bootstrap_servers=KAFKA_SERVERS,
        acks="all",
        value_serializer=lambda value: json.dumps(value, separators=(",", ":")).encode("utf-8"),
    )
    try:
        futures = [producer.send(topic, message) for message in messages]
        producer.flush()
        for future in futures:
            future.get(timeout=10)
    finally:
        producer.close()


def produce_with_retry(messages: list[dict], topic: str) -> None:
    deadline = time.monotonic() + 30
    while True:
        try:
            produce(messages, topic)
            return
        except Exception:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)


@pytest.fixture(scope="module")
def compose_stack():
    run_compose("down", "-v", "--remove-orphans", check=False)
    try:
        result = run_compose("up", "-d", "--build", check=False)
        if result.returncode != 0:
            raise AssertionError(f"compose up failed\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")
        wait_for(
            lambda: httpx.get(API_URL + "/v1/health", timeout=2).status_code == 200,
            "Event Store API health",
            timeout=90,
        )
        yield
    finally:
        run_compose("down", "-v", "--remove-orphans", check=False)


def fixture_messages(name: str) -> list[dict]:
    return json.loads((ROOT / "fixtures" / name).read_text())


def feedback_envelope(feedback_id: str, feedback_type: str, alert_id: str | None = None) -> dict:
    payload = {
        "feedbackId": feedback_id,
        "uc": "UC1",
        "type": feedback_type,
        "operator": "analyst-e2e",
    }
    if feedback_type == "false_positive":
        payload.update({"alertId": alert_id, "reason": "synthetic benign scanner"})
    else:
        payload.update(
            {
                "window": {"start": "2027-01-10T10:00:00Z", "end": "2027-01-10T10:05:00Z"},
                "entity": {"ip": "192.0.2.20"},
                "expected": {"ruleId": "44"},
                "evidenceRef": "evidence://synthetic/e2e-false-negative",
            }
        )
    return {
        "eventId": f"evt-{feedback_id}",
        "eventType": "AlertFeedbackSubmitted",
        "eventSource": "secanod-api-gateway",
        "timestamp": "2027-01-10T10:06:00Z",
        "specVersion": "1.0",
        "payload": payload,
    }


def mutate_replay_message(template: dict, index: int) -> dict:
    message = deepcopy(template)
    bundle = message["payload"]
    bundle_uuid = str(uuid.uuid4())
    bundle["id"] = "bundle--" + bundle_uuid
    message["eventId"] = str(uuid.uuid4())
    base = datetime.fromisoformat(message["timestamp"].replace("Z", "+00:00"))
    when = (base + timedelta(milliseconds=index)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    message["timestamp"] = when
    message["fixtureScenario"] = "A4-volume-synthetic"
    for obj in bundle["objects"]:
        if obj.get("type") == "observed-data":
            obj["created"] = when
            obj["modified"] = when
            obj["first_observed"] = when
            obj["last_observed"] = when
        elif obj.get("type") == "x-attack-type":
            obj["created"] = when
            obj["modified"] = when
        elif obj.get("type") == "x-mmt-session":
            obj["id"] = "x-mmt-session--" + bundle_uuid
    return message


def volume_messages(template: dict, count: int) -> list[dict]:
    return [mutate_replay_message(template, index) for index in range(count)]


def envelope_timestamp_message(template: dict) -> dict:
    """Synthetic schema-valid alert whose timestamp exists only in the envelope."""
    message = volume_messages(template, 1)[0]
    for obj in message["payload"]["objects"]:
        if obj.get("type") in {"observed-data", "x-attack-type"}:
            obj.pop("first_observed", None)
            obj.pop("created", None)
    return message


def alert_count() -> int:
    return api_get("/v1/alerts")["count"]


def test_poc_path_end_to_end(compose_stack):
    alerts = fixture_messages("d1_alerts.json")
    detections = fixture_messages("detections.json")

    produce_with_retry(alerts, ALERTS_TOPIC)
    wait_for(lambda: alert_count() == len(alerts), "first fixture ingest", timeout=60)
    produce_with_retry(alerts, ALERTS_TOPIC)
    sentinel = volume_messages(alerts[-1], 1)
    produce_with_retry(sentinel, ALERTS_TOPIC)
    wait_for(lambda: alert_count() == len(alerts) + 1, "duplicate fixture replay", timeout=60)
    duplicate_check_count = alert_count()
    assert duplicate_check_count == len(alerts) + 1

    produce_with_retry(detections, DETECTIONS_TOPIC)
    produce_with_retry(detections, DETECTIONS_TOPIC)
    wait_for(lambda: api_get("/v1/detections")["count"] == 1, "detection ingest", timeout=60)
    assert api_get("/v1/detections")["count"] == 1

    gateway = GatewayClientStub(API_URL)
    xai = XaiClientStub(API_URL)
    engine = EngineClientStub(API_URL)

    entity_alerts = gateway.alerts(entity="192.0.2.20")
    assert entity_alerts["count"] == len([item for item in alerts[:3]])
    manipulation = next(item for item in entity_alerts["items"] if item["ruleId"] == "44")
    related = xai.related(manipulation["stixId"], window_seconds=60)
    assert {item["ruleId"] for item in related["items"]} == {"4", "5"}
    assert related["count"] == 2
    assert related["total"] == 2
    assert related["truncated"] is False

    stats = gateway.stats(bucket="hour", group="rule")
    fixture_rules = Counter(
        item["payload"]["objects"][-2]["external_references"][0]["external_id"] for item in alerts[:3]
    )
    stats_rules = {row["rule"]: row["count"] for row in stats["items"] if row["rule"] in fixture_rules}
    assert stats_rules == dict(fixture_rules)

    fp_feedback = feedback_envelope("fb-e2e-fp-1", "false_positive", alert_id=manipulation["stixId"])
    fp_response = gateway.submit_feedback(fp_feedback)
    assert fp_response == {"feedbackId": "fb-e2e-fp-1", "written": 1, "duplicate": False}
    duplicate_response = gateway.submit_feedback(fp_feedback)
    assert duplicate_response == {"feedbackId": "fb-e2e-fp-1", "written": 0, "duplicate": True}

    fn_feedback = feedback_envelope("fb-e2e-fn-1", "false_negative")
    fn_response = gateway.submit_feedback(fn_feedback)
    assert fn_response == {"feedbackId": "fb-e2e-fn-1", "written": 1, "duplicate": False}

    def feedback_summary_ready():
        data = gateway.rule_feedback("44", uc="UC1", limit=5)
        return data if data["counts"] == {"falsePositive": 1, "falseNegative": 1, "total": 2} else None

    summary = wait_for(feedback_summary_ready, "feedback summary visibility", timeout=30)
    assert summary["ruleId"] == "44"
    assert summary["counts"] == {"falsePositive": 1, "falseNegative": 1, "total": 2}
    assert summary["count"] == 2
    assert {item["feedbackId"] for item in summary["items"]} == {"fb-e2e-fp-1", "fb-e2e-fn-1"}
    fp_item = next(item for item in summary["items"] if item["feedbackId"] == "fb-e2e-fp-1")
    assert fp_item["ruleId"] == "44"
    assert fp_item["alertId"] == manipulation["stixId"]

    export_response = httpx.post(
        API_URL + "/v1/exports/training",
        json={"datasetVersion": "e2e-feedback-v1", "uc": "UC1"},
        timeout=10,
    )
    export_response.raise_for_status()
    assert export_response.headers["content-type"].startswith("application/vnd.apache.parquet")
    assert export_response.headers["x-secanod-row-count"] == "2"
    export_table = pq.read_table(io.BytesIO(export_response.content))
    export_rows = export_table.to_pylist()
    assert {row["label"] for row in export_rows} == {"false_positive", "false_negative"}
    assert {row["dataset_version"] for row in export_rows} == {"e2e-feedback-v1"}
    assert all(row["prompt"] and row["response"] for row in export_rows)
    fn_row = next(row for row in export_rows if row["label"] == "false_negative")
    fn_features = json.loads(fn_row["features"])
    assert "feedback" not in fn_features
    assert fn_features["entity"] == "192.0.2.20"
    assert "fb-e2e-fn-1" not in fn_row["features"]
    assert "fb-e2e-fn-1" not in fn_row["prompt"]
    assert json.loads(fn_row["response"]) == {"label": "false_negative"}
    assert fn_row["sample_id"] == "feedback-fb-e2e-fn-1"

    window_body = {
        "windows": [
            {
                "signal": "netflow",
                "windowStart": "2027-01-10T10:00:00Z",
                "windowEnd": "2027-01-10T10:05:00Z",
                "features": {"events": 3},
                "eventId": "e2e-window-1",
            }
        ]
    }
    response_body = engine.put_windows("192.0.2.20", window_body)
    assert response_body["written"] == 1
    wait_for(lambda: engine.get_windows("192.0.2.20")["count"] == 1, "window read", timeout=30)

    window_body["windows"][0]["features"] = {"events": 4}
    engine.put_windows("192.0.2.20", window_body)

    def updated_window():
        data = engine.get_windows("192.0.2.20")
        return data["count"] == 1 and data["items"][0]["features"] == {"events": 4}

    wait_for(updated_window, "window upsert", timeout=30)
    windows = engine.get_windows("192.0.2.20")
    assert windows["count"] == 1
    assert windows["items"][0]["features"] == {"events": 4}

    baseline_body = {
        "status": "training",
        "versionTime": "2027-01-10T10:00:00Z",
        "parameters": {
            "lifecycle": {"initialTrainingPeriodSeconds": 300},
            "model": {"mean": 3, "stddev": 1},
        },
        "rareEvents": [
            {
                "kind": "maintenance",
                "entity": "192.0.2.20",
                "label": "synthetic-maintenance-window",
                "evidenceRef": "evidence://synthetic/e2e-maintenance",
            }
        ],
    }
    baseline_response = engine.put_baseline("192.0.2.20", "netflow", baseline_body)
    assert baseline_response["version"] == 1
    assert baseline_response["status"] == "training"

    baseline_update = {
        "status": "active",
        "versionTime": "2027-01-24T10:00:00Z",
        "parameters": {
            "lifecycle": {"initialTrainingPeriodSeconds": 300},
            "model": {"mean": 4, "stddev": 1},
        },
    }
    update_response = engine.put_baseline("192.0.2.20", "netflow", baseline_update)
    assert update_response["version"] == 2
    assert update_response["status"] == "active"

    def active_baseline_ready():
        data = engine.get_baseline("192.0.2.20", "netflow", status="active")
        return (
            data["version"] == 2
            and data["rareEvents"] == baseline_body["rareEvents"]
            and data["parameters"]["lifecycle"]["initialTrainingPeriodSeconds"] == 300
        )

    wait_for(active_baseline_ready, "baseline lifecycle update", timeout=30)
    active_baseline = engine.get_baseline("192.0.2.20", "netflow", status="active")
    assert active_baseline["parameters"]["model"] == {"mean": 4, "stddev": 1}
    initial_baseline = engine.get_baseline("192.0.2.20", "netflow", version=1)
    assert initial_baseline["status"] == "training"
    assert initial_baseline["rareEvents"] == baseline_body["rareEvents"]

    volume_size = 300
    volume = volume_messages(alerts[-1], volume_size)
    envelope_only = envelope_timestamp_message(alerts[-1])
    envelope_only["timestamp"] = "2027-01-10T11:00:00Z"
    before_volume = alert_count()
    started = time.monotonic()
    produce_with_retry(volume, ALERTS_TOPIC)
    wait_for(
        lambda: alert_count() == before_volume + volume_size,
        "synthetic A4 volume ingest",
        timeout=120,
    )
    elapsed = time.monotonic() - started
    rate = volume_size / elapsed if elapsed else 0
    print(f"synthetic A4 volume: ingested={volume_size} elapsed_s={elapsed:.3f} rate_per_s={rate:.1f}")

    produce_with_retry([envelope_only], ALERTS_TOPIC)
    wait_for(
        lambda: alert_count() == before_volume + volume_size + 1,
        "initial envelope-timestamp alert ingest",
        timeout=60,
    )

    run_compose("restart", "ingest")
    produce_with_retry(volume, ALERTS_TOPIC)
    republished_envelope_only = deepcopy(envelope_only)
    republished_envelope_only["eventId"] = str(uuid.uuid4())
    republished_envelope_only["timestamp"] = "2027-01-10T12:00:00Z"
    produce_with_retry([republished_envelope_only], ALERTS_TOPIC)
    final_sentinel = volume_messages(alerts[-1], 1)
    produce_with_retry(final_sentinel, ALERTS_TOPIC)
    wait_for(
        lambda: alert_count() == before_volume + volume_size + 2,
        "volume and envelope-timestamp duplicate replay",
        timeout=120,
    )
    assert alert_count() == before_volume + volume_size + 2

    import_command = [
        sys.executable,
        "-m",
        "secanod_event_store.archive_import",
        str(ROOT / "fixtures/archives/mmt-security.csv"),
        "--priority",
        "high",
    ]
    imported = subprocess.run(import_command, check=False, text=True, capture_output=True)
    assert imported.returncode == 0, imported.stderr
    assert "imported 2 historic alerts" in imported.stdout
    wait_for(
        lambda: api_get("/v1/alerts", entity="192.0.2.200")["count"] == 2,
        "historic alert import",
        timeout=30,
    )
    historic = api_get("/v1/alerts", entity="192.0.2.200")
    assert {item["ruleId"] for item in historic["items"]} == {"27", "69"}
    assert {item["priority"] for item in historic["items"]} == {"high"}
    assert all(item["timestamp"].startswith("2015-06-08T08:08:") for item in historic["items"])

    duplicate_import = subprocess.run(import_command, check=False, text=True, capture_output=True)
    assert duplicate_import.returncode == 0, duplicate_import.stderr
    assert "imported 0 historic alerts" in duplicate_import.stdout
    assert "2 duplicates" in duplicate_import.stdout
    assert api_get("/v1/alerts", entity="192.0.2.200")["count"] == 2

    detections_response = api_get("/v1/detections", entity="192.0.2.20", label="brute-force")
    assert detections_response["count"] == 1
    assert detections_response["items"][0]["detectionId"] == "det-fixture-a1-manipulation"


def test_sensitive_alert_is_ingested_but_not_exported(compose_stack):
    template = fixture_messages("d1_alerts.json")[0]
    sensitive = volume_messages(template, 1)[0]
    sensitive["payload"]["dataClass"] = "sensitive"
    probe = volume_messages(template, 1)[0]
    before = alert_count()

    produce_with_retry([sensitive], ALERTS_TOPIC)
    produce_with_retry([probe], ALERTS_TOPIC)
    wait_for(lambda: alert_count() == before + 1, "sensitive export guard probe", timeout=60)

    response = httpx.get(f"{API_URL}/v1/alerts/{sensitive['payload']['id']}", timeout=5)
    assert response.status_code == 404
    exported = api_get("/v1/alerts")["items"]
    assert sensitive["payload"]["id"] not in {item["stixId"] for item in exported}


def test_retention_sweep_drops_expired_uc_partition_in_questdb(compose_stack):
    client = QuestDBClient("http://127.0.0.1:19121", timeout=5)
    policy = parse_retention_policy(
        json.dumps(
            [
                {"table": "audit", "uc": "UC1", "dataClass": "internal", "ttlSeconds": 3600},
                {"table": "audit", "ttlSeconds": 864000},
            ]
        )
    )
    store = QuestDBEventStore(
        client,
        ROOT / "schemas/tables.sql",
        retention_policy=policy,
        clock=lambda: datetime(2027, 1, 10, tzinfo=UTC),
    )

    def insert_probe(change_id: str, uc: str, ts: datetime) -> None:
        client.execute(
            "INSERT INTO audit (ts, change_id, object, action, operator, uc, data_class, "
            "justification, expiry, payload) "
            f"VALUES ({sql_timestamp(ts)}, {sql_string(change_id)}, 'alert', 'retention-probe', 'e2e', "
            f"{sql_string(uc)}, 'internal', 'synthetic retention probe', null, '{{}}')"
        )

    def count(change_id: str) -> int:
        rows = client.query(f"SELECT count() AS n FROM audit WHERE change_id = {sql_string(change_id)}")
        return int(rows[0]["n"])

    try:
        # The physical cutoff is the longest applicable TTL (ten days from the
        # catch-all rule) before the fixed clock, floored to a UTC day:
        # 2026-12-31. The UC1 probe sits in an older partition and is long
        # expired under its one-hour rule; the UC2 probe is younger than the
        # catch-all TTL, so its partition must survive.
        insert_probe("retention-expired-uc1", "UC1", datetime(2026, 12, 30, tzinfo=UTC))
        insert_probe("retention-retained-uc2", "UC2", datetime(2027, 1, 2, tzinfo=UTC))
        wait_for(lambda: count("retention-expired-uc1") == 1, "expired probe visibility", timeout=30)
        wait_for(lambda: count("retention-retained-uc2") == 1, "retained probe visibility", timeout=30)
        assert store.sweep_retention() == {"audit": "2026-12-31"}

        wait_for(lambda: count("retention-expired-uc1") == 0, "expired partition drop", timeout=30)
        assert count("retention-retained-uc2") == 1
    finally:
        store.close()
