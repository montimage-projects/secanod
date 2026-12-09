import asyncio
import io
import json
from collections import Counter
from datetime import timedelta
from pathlib import Path

import pyarrow.parquet as pq
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from secanod_event_store.api import create_app, make_store, retention_sweep_loop, stream_models_response
from secanod_event_store.config import Settings
from secanod_event_store.contracts import format_datetime, parse_alert_message, parse_detection_message
from secanod_event_store.models import BaselineRecord, BaselineWriteRequest, WindowSnapshot
from secanod_event_store.retention import parse_retention_policy
from secanod_event_store.storage import QuestDBError, floor_time
from secanod_event_store.training_export import build_training_samples, engine_jsonl_lines

ROOT = Path(__file__).resolve().parents[2]


class FakeStore:
    def __init__(self):
        self.alerts = []
        self.detections = []
        self.feedback = []
        self.windows = {}
        self.baselines = {}
        self.schema_ready = False

    def init_schema(self):
        self.schema_ready = True

    def close(self):
        pass

    def healthy(self):
        return True

    def insert_alert_if_absent(self, alert):
        if any(item.stix_id == alert.stix_id for item in self.alerts):
            return False
        self.alerts.append(alert)
        return True

    def insert_detection_if_absent(self, detection):
        if any(item.event_id == detection.event_id for item in self.detections):
            return False
        self.detections.append(detection)
        return True

    def insert_feedback_if_absent(self, feedback):
        if any(item.feedback_id == feedback.feedback_id for item in self.feedback):
            return False
        self.feedback.append(feedback)
        return True

    def export_visible(self, item):
        return item.data_class in {"public", "internal"}

    def feedback_export_visible(self, item):
        if not self.export_visible(item):
            return False
        if item.alert_id is None:
            return True
        return self.get_alert(item.alert_id) is not None

    def search_feedback(self, uc=None, from_time=None, to_time=None, limit=None):
        items = [item for item in self.feedback if self.feedback_export_visible(item)]
        if uc:
            items = [item for item in items if item.uc == uc]
        if from_time:
            items = [item for item in items if item.timestamp >= from_time]
        if to_time:
            items = [item for item in items if item.timestamp <= to_time]
        items = sorted(items, key=lambda item: item.timestamp)
        return items[:limit] if limit else items

    def feedback_summary(self, rule_id, uc=None, latest_limit=5):
        matching = [
            item
            for item in self.feedback
            if item.rule_id == rule_id
            and (uc is None or item.uc == uc)
            and self.feedback_export_visible(item)
        ]
        false_positive = len([item for item in matching if item.type == "false_positive"])
        false_negative = len([item for item in matching if item.type == "false_negative"])
        items = sorted(matching, key=lambda item: item.timestamp, reverse=True)[:latest_limit]
        return {
            "falsePositive": false_positive,
            "falseNegative": false_negative,
            "total": false_positive + false_negative,
            "items": items,
        }

    def search_alerts(
        self, entity=None, from_time=None, to_time=None, rule=None, priority=None, uc=None, limit=None
    ):
        items = [item for item in self.alerts if self.export_visible(item)]
        if entity:
            items = [item for item in items if item.src == entity or item.dst == entity]
        if from_time:
            items = [item for item in items if item.timestamp >= from_time]
        if to_time:
            items = [item for item in items if item.timestamp <= to_time]
        if rule:
            items = [item for item in items if item.rule_id == rule]
        if priority:
            items = [item for item in items if item.priority == priority]
        if uc:
            items = [item for item in items if item.uc == uc]
        items = sorted(items, key=lambda item: item.timestamp)
        return items[:limit] if limit else items

    def get_alert(self, stix_id, include_sensitive=False):
        return next(
            (
                item
                for item in self.alerts
                if item.stix_id == stix_id and (include_sensitive or self.export_visible(item))
            ),
            None,
        )

    def related_alerts(self, stix_id, window_seconds, limit=100):
        source = self.get_alert(stix_id)
        if source is None:
            raise KeyError(stix_id)
        endpoints = {value for value in (source.src, source.dst) if value}
        if not endpoints:
            return [], 0
        start = source.timestamp - timedelta(seconds=window_seconds)
        end = source.timestamp + timedelta(seconds=window_seconds)
        matches = [
            item
            for item in self.search_alerts(from_time=start, to_time=end, uc=source.uc)
            if item.stix_id != stix_id and endpoints.intersection({item.src, item.dst} - {None})
        ]
        newest = sorted(matches, key=lambda item: item.timestamp, reverse=True)[:limit]
        return sorted(newest, key=lambda item: item.timestamp), len(matches)

    def search_detections(self, entity=None, from_time=None, to_time=None, label=None, uc=None, limit=None):
        items = [item for item in self.detections if self.export_visible(item)]
        if entity:
            items = [item for item in items if item.entity == entity]
        if label:
            items = [item for item in items if item.label == label]
        if uc:
            items = [item for item in items if item.uc == uc]
        items = sorted(items, key=lambda item: item.timestamp)
        return items[:limit] if limit else items

    def put_windows(self, entity, windows, uc, data_class):
        for window in windows:
            key = (entity, window.signal, uc, window.window_start)
            self.windows[key] = WindowSnapshot(
                signal=window.signal,
                windowStart=window.window_start,
                windowEnd=window.window_end,
                features=window.features,
                eventId=window.event_id,
                uc=uc,
                dataClass=data_class,
            )
        return len(windows)

    def get_windows(self, entity, uc=None):
        items = [
            item
            for key, item in self.windows.items()
            if key[0] == entity and (uc is None or key[2] == uc) and self.export_visible(item)
        ]
        latest = {}
        for item in items:
            if item.signal not in latest or item.window_start >= latest[item.signal].window_start:
                latest[item.signal] = item
        return [latest[key] for key in sorted(latest)]

    def put_baseline(self, entity, signal, baseline, uc, data_class):
        key = (entity, signal, uc)
        versions = self.baselines.setdefault(key, [])
        latest_version = max((item.version for item in versions), default=0)
        if baseline.version is None:
            version = latest_version + 1
        elif baseline.version <= latest_version:
            raise ValueError("baseline version must be greater than the latest stored version")
        else:
            version = baseline.version
        rare_events = baseline.rare_events
        if rare_events is None:
            rare_events = list(versions[-1].rare_events) if versions else []
        record = BaselineRecord(
            entity=entity,
            signal=signal,
            uc=uc,
            dataClass=data_class,
            version=version,
            status=baseline.status,
            versionTime=baseline.version_time,
            parameters=baseline.parameters,
            rareEvents=rare_events,
        )
        versions.append(record)
        return record

    def get_baseline(self, entity, signal, uc=None, version=None, status=None):
        key = (entity, signal, uc or "UC1")
        items = [item for item in self.baselines.get(key, []) if self.export_visible(item)]
        if uc is None:
            items = [
                item
                for key_items in self.baselines.values()
                for item in key_items
                if item.entity == entity and item.signal == signal and self.export_visible(item)
            ]
        if version is not None:
            items = [item for item in items if item.version == version]
        if status:
            items = [item for item in items if item.status == status]
        return max(items, key=lambda item: item.version, default=None)

    def search_windows(self, entity, from_time, to_time, uc=None, limit=None):
        items = [
            item
            for key, item in self.windows.items()
            if key[0] == entity
            and (uc is None or key[2] == uc)
            and self.export_visible(item)
            and item.window_start <= to_time
            and item.window_end >= from_time
        ]
        items = sorted(items, key=lambda item: item.window_start)
        return items[:limit] if limit else items

    def alert_stats(self, bucket, groups, from_time=None, to_time=None, uc=None):
        allowed = {"rule": "rule_id", "priority": "priority", "uc": "uc"}
        if any(group not in allowed for group in groups):
            raise ValueError("bad group")
        rows = self.search_alerts(from_time=from_time, to_time=to_time, uc=uc)
        counts = Counter()
        for row in rows:
            key = tuple(getattr(row, allowed[group]) for group in groups)
            counts[(floor_time(row.timestamp, bucket), key)] += 1
        return [
            {"bucket": format_datetime(bucket_start), "count": count, **dict(zip(groups, key, strict=False))}
            for (bucket_start, key), count in sorted(counts.items())
        ]


@pytest.fixture
def client_and_store():
    store = FakeStore()
    app = create_app(store=store, settings=Settings())
    with TestClient(app) as client:
        yield client, store


def seed_alerts(store):
    messages = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())
    for message in messages:
        store.insert_alert_if_absent(parse_alert_message(message, "UC1", "internal"))
    return messages


def test_health(client_and_store):
    client, store = client_and_store
    assert store.schema_ready
    response = client.get("/v1/health")
    assert response.status_code == 200
    assert response.json()["backend"] == "questdb"


def test_stream_models_response_consumes_only_first_item_before_streaming():
    message = json.loads((ROOT / "fixtures/d1_alerts.json").read_text())[0]
    alert = parse_alert_message(message, "UC1", "internal")
    consumed = []

    def items():
        for _ in range(2):
            consumed.append(alert.stix_id)
            yield alert

    response = stream_models_response(items(), {"total": 2, "truncated": False})

    assert response.media_type == "application/json"
    assert consumed == [alert.stix_id]


def test_alert_search_get_and_related(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)

    response = client.get("/v1/alerts", params={"entity": "192.0.2.20"})
    assert response.status_code == 200
    assert response.json()["count"] == 3
    assert {item["ruleId"] for item in response.json()["items"]} == {"4", "5", "44"}

    manipulation_id = messages[2]["payload"]["id"]
    response = client.get(f"/v1/alerts/{manipulation_id}")
    assert response.status_code == 200
    assert response.json()["stixId"] == manipulation_id

    response = client.get(f"/v1/related/{manipulation_id}", params={"window": 60})
    assert response.status_code == 200
    assert {item["ruleId"] for item in response.json()["items"]} == {"4", "5"}


def test_related_default_limit_reports_total_and_truncation(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    manipulation_id = messages[2]["payload"]["id"]
    source = next(item for item in store.alerts if item.stix_id == manipulation_id)
    for index in range(120):
        store.insert_alert_if_absent(
            source.model_copy(
                update={
                    "stix_id": f"bundle--flood-{index}",
                    "timestamp": source.timestamp - timedelta(seconds=index + 1),
                    "rule_id": "flood",
                }
            )
        )

    response = client.get(f"/v1/related/{manipulation_id}", params={"window": 300})

    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 100
    assert len(body["items"]) == 100
    assert body["total"] == 122
    assert body["truncated"] is True


def test_related_limit_is_bounded_and_validated(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    manipulation_id = messages[2]["payload"]["id"]
    response = client.get(f"/v1/related/{manipulation_id}", params={"window": 60, "limit": 1})
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 1
    assert body["total"] == 2
    assert body["truncated"] is True

    for limit in (0, 101):
        response = client.get(f"/v1/related/{manipulation_id}", params={"window": 60, "limit": limit})
        assert response.status_code == 422


def test_sensitive_alert_is_not_exported_but_remains_joinable_internally(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    sensitive_id = messages[0]["payload"]["id"]
    store.alerts[0] = store.alerts[0].model_copy(update={"data_class": "sensitive"})

    response = client.get("/v1/alerts")
    assert response.status_code == 200
    assert response.json()["count"] == 4
    assert sensitive_id not in {item["stixId"] for item in response.json()["items"]}
    assert client.get(f"/v1/alerts/{sensitive_id}").status_code == 404

    body = feedback_body("fb-sensitive-alert", "false_positive", alert_id=sensitive_id)
    response = client.post("/v1/feedback", json=body)
    assert response.status_code == 200
    assert response.json()["written"] == 1
    assert store.feedback[0].rule_id == "4"
    assert store.feedback[0].data_class == "sensitive"

    response = client.get("/v1/rules/4/feedback")
    assert response.status_code == 200
    assert response.json()["counts"] == {"falsePositive": 0, "falseNegative": 0, "total": 0}
    assert response.json()["items"] == []


def test_stats_counts_by_rule(client_and_store):
    client, store = client_and_store
    seed_alerts(store)
    response = client.get("/v1/stats", params={"bucket": "hour", "group": "rule"})
    assert response.status_code == 200
    rows = response.json()["items"]
    assert {row["rule"] for row in rows} == {"4", "5", "44", "230", "231"}
    assert all(row["count"] == 1 for row in rows)

    response = client.get("/v1/stats", params={"bucket": "hour", "group": "rule,nope"})
    assert response.status_code == 422


def test_windows_put_get_and_upsert(client_and_store):
    client, _store = client_and_store
    body = {
        "windows": [
            {
                "signal": "netflow",
                "windowStart": "2027-01-10T10:00:00Z",
                "windowEnd": "2027-01-10T10:05:00Z",
                "features": {"events": 3},
                "eventId": "window-1",
            }
        ]
    }
    response = client.put("/v1/windows/192.0.2.20", json=body)
    assert response.status_code == 200
    assert response.json()["written"] == 1

    body["windows"][0]["features"] = {"events": 4}
    response = client.put("/v1/windows/192.0.2.20", json=body)
    assert response.status_code == 200

    response = client.get("/v1/windows/192.0.2.20")
    assert response.status_code == 200
    data = response.json()
    assert data["count"] == 1
    assert data["items"][0]["features"] == {"events": 4}
    assert data["items"][0]["uc"] == "UC1"


def test_detection_search(client_and_store):
    client, store = client_and_store
    message = json.loads((ROOT / "fixtures/detections.json").read_text())[0]
    store.insert_detection_if_absent(parse_detection_message(message, "internal"))
    response = client.get("/v1/detections", params={"entity": "192.0.2.20", "label": "brute-force"})
    assert response.status_code == 200
    assert response.json()["count"] == 1
    assert response.json()["items"][0]["detectionId"] == "det-fixture-a1-manipulation"


def test_window_input_validation(client_and_store):
    client, _store = client_and_store
    response = client.put("/v1/windows/entity", json={"windows": []})
    assert response.status_code == 422

    window = {
        "signal": "netflow",
        "windowStart": "2027-01-10T10:00:00Z",
        "windowEnd": "2027-01-10T10:05:00Z",
        "features": {"events": 1},
    }
    response = client.put("/v1/windows/entity", json={"dataClass": "restricted", "windows": [window]})
    assert response.status_code == 422
    response = client.put("/v1/windows/entity", json={"dataClass": None, "windows": [window]})
    assert response.status_code == 422


def test_training_export_returns_feedback_labelled_parquet_and_engine_rows(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    alert_id = messages[2]["payload"]["id"]
    assert (
        client.post(
            "/v1/feedback", json=feedback_body("fb-export-fp", "false_positive", alert_id=alert_id)
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/v1/feedback", json=feedback_body("fb-export-fn", "false_negative", rule_id="44")
        ).status_code
        == 200
    )
    client.put(
        "/v1/windows/192.0.2.20",
        json={
            "windows": [
                {
                    "signal": "netflow",
                    "windowStart": "2027-01-10T10:00:00Z",
                    "windowEnd": "2027-01-10T10:05:00Z",
                    "features": {"events": 3},
                }
            ]
        },
    )

    response = client.post(
        "/v1/exports/training",
        json={"datasetVersion": "unit-export-v1", "uc": "UC1"},
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/vnd.apache.parquet")
    assert response.headers["x-secanod-dataset-version"] == "unit-export-v1"
    assert response.headers["x-secanod-row-count"] == "2"
    assert "secanod-training-unit-export-v1.parquet" in response.headers["content-disposition"]

    table = pq.read_table(io.BytesIO(response.content))
    assert table.schema.metadata[b"secanod.export.format"] == b"secanod-training-v1"
    rows = table.to_pylist()
    assert len(rows) == 2
    assert {row["label"] for row in rows} == {"false_positive", "false_negative"}
    assert {row["dataset_version"] for row in rows} == {"unit-export-v1"}
    assert {row["source"] for row in rows} == {"feedback"}
    assert all(row["prompt"] and row["response"] for row in rows)
    fp_row = next(row for row in rows if row["label"] == "false_positive")
    features = json.loads(fp_row["features"])
    assert features["alert"]["stixId"] == alert_id
    assert "feedback" not in features
    assert json.loads(fp_row["response"]) == {"label": "false_positive"}

    engine_rows = [json.loads(line) for line in engine_jsonl_lines(rows)]
    assert all(set(row) >= {"prompt", "response", "metadata"} for row in engine_rows)
    assert all(isinstance(row["prompt"], str) and row["prompt"] for row in engine_rows)
    assert all(isinstance(row["response"], str) and row["response"] for row in engine_rows)


def test_training_export_contains_public_feedback_and_omits_sensitive_row(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    alert_id = messages[2]["payload"]["id"]
    public = feedback_body("fb-issue28-public", "false_positive", alert_id=alert_id, data_class="public")
    sensitive = feedback_body("fb-issue28-sensitive", "false_negative", rule_id="44", data_class="sensitive")

    for body in (public, sensitive):
        response = client.post("/v1/feedback", json=body)
        assert response.status_code == 200
        assert response.json()["written"] == 1

    rows = export_rows(client, uc="UC1")
    assert len(rows) == 1
    assert rows[0]["sample_id"] == "feedback-fb-issue28-public"
    assert rows[0]["data_class"] == "public"
    assert rows[0]["label"] == "false_positive"


def test_training_export_filters_and_empty_extract_is_valid_parquet(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    alert_id = messages[2]["payload"]["id"]
    client.post("/v1/feedback", json=feedback_body("fb-export-filter", "false_positive", alert_id=alert_id))

    response = client.post(
        "/v1/exports/training",
        json={"uc": "UC9", "datasetVersion": "empty-v1"},
    )
    assert response.status_code == 200
    assert response.headers["x-secanod-row-count"] == "0"
    assert pq.read_table(io.BytesIO(response.content)).num_rows == 0

    response = client.post(
        "/v1/exports/training",
        json={"datasetVersion": "bad version"},
    )
    assert response.status_code == 422


def export_rows(client, **body):
    response = client.post("/v1/exports/training", json={"datasetVersion": "test-export-v1", **body})
    assert response.status_code == 200
    return pq.read_table(io.BytesIO(response.content)).to_pylist()


def test_training_export_features_and_prompt_carry_no_feedback_annotation(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    alert_id = messages[2]["payload"]["id"]
    client.post("/v1/feedback", json=feedback_body("fb-leak-fp", "false_positive", alert_id=alert_id))
    client.post("/v1/feedback", json=feedback_body("fb-leak-fn", "false_negative", rule_id="44"))

    rows = export_rows(client, uc="UC1")
    assert len(rows) == 2
    annotation_tokens = (
        "feedbackId",
        "fb-leak-fp",
        "fb-leak-fn",
        "false_positive",
        "false_negative",
        "reason",
        "benign scanner",
        "operator",
        "analyst-1",
        "evidenceRef",
        "evidence://synthetic/fn-1",
        "expected",
    )
    for row in rows:
        features = json.loads(row["features"])
        assert "feedback" not in features
        for token in annotation_tokens:
            assert token not in row["features"]
            assert token not in row["prompt"]
        assert json.loads(row["response"]) == {"label": row["label"]}

    engine_rows = [json.loads(line) for line in engine_jsonl_lines(rows)]
    fp_engine_row = next(row for row in engine_rows if row["metadata"]["sampleId"] == "feedback-fb-leak-fp")
    assert json.loads(fp_engine_row["response"]) == {"label": "false_positive"}
    assert "fb-leak-fp" not in fp_engine_row["prompt"]


def test_training_export_excludes_feedback_linked_to_sensitive_alert(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    alert_id = messages[2]["payload"]["id"]
    target = next(item for item in store.alerts if item.stix_id == alert_id)
    target.data_class = "sensitive"
    client.post("/v1/feedback", json=feedback_body("fb-sensitive-alert", "false_positive", alert_id=alert_id))

    assert store.feedback[0].data_class == "sensitive"
    assert export_rows(client, uc="UC1") == []


@pytest.mark.parametrize("alert_data_class", ["sensitive", "restricted"])
def test_legacy_internal_feedback_linked_to_hidden_alert_is_not_exported(client_and_store, alert_data_class):
    client, store = client_and_store
    messages = seed_alerts(store)
    alert_id = messages[2]["payload"]["id"]
    target = next(item for item in store.alerts if item.stix_id == alert_id)
    target.data_class = alert_data_class
    client.post("/v1/feedback", json=feedback_body("fb-hidden-alert", "false_positive", alert_id=alert_id))
    # Rows written before classification propagation can still be export-visible internally.
    store.feedback[0] = store.feedback[0].model_copy(update={"data_class": "internal"})

    response = client.get("/v1/rules/44/feedback")
    assert response.status_code == 200
    assert response.json()["counts"] == {"falsePositive": 0, "falseNegative": 0, "total": 0}
    assert response.json()["items"] == []
    assert alert_id not in response.text
    assert export_rows(client, uc="UC1") == []

    # The projection remains defence-in-depth if internal code ever passes such
    # a legacy row directly instead of taking the export-safe read path.
    rows = build_training_samples(store, [store.feedback[0]], "legacy-projection-check")
    assert len(rows) == 1
    features = json.loads(rows[0]["features"])
    assert features["alert"] is None
    assert features["entity"] is None
    assert features["detections"] == []
    assert features["windows"] == []
    assert alert_id not in rows[0]["features"]
    assert "192.0.2.10" not in rows[0]["features"]
    assert "192.0.2.20" not in rows[0]["features"]
    assert features["contextWindow"] == {
        "start": "2027-01-10T10:01:00.000000Z",
        "end": "2027-01-10T10:11:00.000000Z",
    }


def test_training_export_excludes_sensitive_detections_and_windows(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    alert_id = messages[2]["payload"]["id"]
    client.post(
        "/v1/feedback", json=feedback_body("fb-sensitive-context", "false_positive", alert_id=alert_id)
    )
    # The linked alert's source endpoint is 192.0.2.10, which becomes the context entity.
    detection = parse_detection_message(
        json.loads((ROOT / "fixtures/detections.json").read_text())[0], "internal"
    )
    visible = detection.model_copy(update={"entity": "192.0.2.10", "event_id": "det-visible"})
    hidden = detection.model_copy(
        update={"entity": "192.0.2.10", "event_id": "det-hidden", "data_class": "sensitive"}
    )
    store.insert_detection_if_absent(visible)
    store.insert_detection_if_absent(hidden)
    window = {
        "signal": "netflow",
        "windowStart": "2027-01-10T10:00:00Z",
        "windowEnd": "2027-01-10T10:05:00Z",
        "features": {"events": 3},
    }
    client.put("/v1/windows/192.0.2.10", json={"windows": [window]})
    client.put(
        "/v1/windows/192.0.2.10",
        json={"dataClass": "sensitive", "windows": [dict(window, signal="dns")]},
    )

    rows = export_rows(client, uc="UC1")
    assert len(rows) == 1
    features = json.loads(rows[0]["features"])
    assert features["entity"] == "192.0.2.10"
    assert [item["eventId"] for item in features["detections"]] == ["det-visible"]
    assert [item["signal"] for item in features["windows"]] == ["netflow"]
    assert "det-hidden" not in rows[0]["features"]
    assert "sensitive" not in rows[0]["features"]


def test_training_export_uses_windows_overlapping_the_sample_context(client_and_store):
    client, store = client_and_store
    client.post("/v1/feedback", json=feedback_body("fb-pit-fn", "false_negative", rule_id="44"))
    overlapping = {
        "signal": "netflow",
        "windowStart": "2027-01-10T10:00:00Z",
        "windowEnd": "2027-01-10T10:05:00Z",
        "features": {"events": 3},
    }
    partial = {
        "signal": "dns",
        "windowStart": "2027-01-10T10:04:00Z",
        "windowEnd": "2027-01-10T10:09:00Z",
        "features": {"events": 5},
    }
    newer = {
        "signal": "netflow",
        "windowStart": "2027-01-10T11:00:00Z",
        "windowEnd": "2027-01-10T11:05:00Z",
        "features": {"events": 99},
    }
    # The newer snapshot is written before the export runs, but the false-negative sample
    # covers 10:00-10:05 and must only see snapshots overlapping that range.
    client.put("/v1/windows/192.0.2.20", json={"windows": [overlapping, partial, newer]})

    rows = export_rows(client, uc="UC1")
    assert len(rows) == 1
    features = json.loads(rows[0]["features"])
    assert features["contextWindow"] == {
        "start": "2027-01-10T10:00:00.000000Z",
        "end": "2027-01-10T10:05:00.000000Z",
    }
    by_signal = {item["signal"]: item for item in features["windows"]}
    assert set(by_signal) == {"netflow", "dns"}
    assert by_signal["netflow"]["features"] == {"events": 3}
    assert by_signal["dns"]["features"] == {"events": 5}
    assert "99" not in rows[0]["features"]


def test_training_export_ignores_malformed_false_positive_window(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    alert_id = messages[2]["payload"]["id"]
    body = feedback_body("fb-malformed-window", "false_positive", alert_id=alert_id)
    body["payload"]["window"] = {"start": "not-a-timestamp", "end": "also-not-a-timestamp"}
    assert client.post("/v1/feedback", json=body).status_code == 200

    rows = export_rows(client, uc="UC1")
    assert len(rows) == 1
    features = json.loads(rows[0]["features"])
    alert = next(item for item in store.alerts if item.stix_id == alert_id)
    assert features["contextWindow"] == {
        "start": format_datetime(alert.timestamp - timedelta(seconds=300)),
        "end": format_datetime(alert.timestamp + timedelta(seconds=300)),
    }


def baseline_body(**overrides):
    body = {
        "status": "training",
        "versionTime": "2027-01-10T10:00:00Z",
        "parameters": {
            "lifecycle": {"initialTrainingPeriodSeconds": 300},
            "model": {"mean": 10, "stddev": 2},
        },
        "rareEvents": [
            {"kind": "maintenance", "entity": "192.0.2.20", "label": "synthetic-maintenance-window"}
        ],
    }
    body.update(overrides)
    return body


def test_baselines_put_get_versions_and_rare_event_carry_forward(client_and_store):
    client, _store = client_and_store
    response = client.put("/v1/baselines/192.0.2.20/netflow", json=baseline_body())
    assert response.status_code == 200
    assert response.json() == {
        "entity": "192.0.2.20",
        "signal": "netflow",
        "version": 1,
        "status": "training",
        "written": 1,
    }

    update = baseline_body(
        status="active",
        versionTime="2027-01-24T10:00:00Z",
        parameters={"lifecycle": {"initialTrainingPeriodSeconds": 300}, "model": {"mean": 11}},
    )
    del update["rareEvents"]
    response = client.put("/v1/baselines/192.0.2.20/netflow", json=update)
    assert response.status_code == 200
    assert response.json()["version"] == 2

    response = client.get("/v1/baselines/192.0.2.20/netflow")
    assert response.status_code == 200
    data = response.json()
    assert data["version"] == 2
    assert data["status"] == "active"
    assert data["parameters"]["lifecycle"]["initialTrainingPeriodSeconds"] == 300
    assert data["rareEvents"] == [
        {"kind": "maintenance", "entity": "192.0.2.20", "label": "synthetic-maintenance-window"}
    ]
    assert data["uc"] == "UC1"
    assert data["dataClass"] == "internal"

    response = client.get("/v1/baselines/192.0.2.20/netflow", params={"version": 1})
    assert response.status_code == 200
    assert response.json()["status"] == "training"
    response = client.get("/v1/baselines/192.0.2.20/netflow", params={"status": "training"})
    assert response.status_code == 200
    assert response.json()["version"] == 1


def test_baseline_unknown_and_filter_miss_are_404(client_and_store):
    client, _store = client_and_store
    response = client.get("/v1/baselines/192.0.2.20/netflow")
    assert response.status_code == 404
    assert response.json()["detail"] == "baseline not found"
    client.put("/v1/baselines/192.0.2.20/netflow", json=baseline_body())
    response = client.get("/v1/baselines/192.0.2.20/netflow", params={"status": "retired"})
    assert response.status_code == 404


def test_baseline_version_must_increase(client_and_store):
    client, _store = client_and_store
    first = baseline_body(version=2)
    assert client.put("/v1/baselines/e1/netflow", json=first).status_code == 200
    duplicate = baseline_body(version=2, status="active", versionTime="2027-01-11T10:00:00Z")
    response = client.put("/v1/baselines/e1/netflow", json=duplicate)
    assert response.status_code == 422
    assert "greater than" in response.json()["detail"]


def test_baseline_input_validation(client_and_store):
    client, _store = client_and_store
    missing_lifecycle = baseline_body(parameters={"model": {}})
    assert client.put("/v1/baselines/e1/netflow", json=missing_lifecycle).status_code == 422
    for period in [0, -1]:
        bad_period = baseline_body(
            parameters={"lifecycle": {"initialTrainingPeriodSeconds": period}, "model": {}}
        )
        assert client.put("/v1/baselines/e1/netflow", json=bad_period).status_code == 422
    for period in [float("nan"), float("inf")]:
        bad_period = baseline_body(
            parameters={"lifecycle": {"initialTrainingPeriodSeconds": period}, "model": {}}
        )
        with pytest.raises(ValidationError, match="positive number"):
            BaselineWriteRequest(**bad_period)
    bad_status = baseline_body(status="candidate")
    assert client.put("/v1/baselines/e1/netflow", json=bad_status).status_code == 422
    bad_data_class = baseline_body(dataClass="partner-private")
    assert client.put("/v1/baselines/e1/netflow", json=bad_data_class).status_code == 422


def test_baseline_tags_come_from_body_then_settings(client_and_store):
    client, _store = client_and_store
    body = baseline_body(uc="UC5", dataClass="public")
    client.put("/v1/baselines/e1/netflow", json=body)
    assert client.get("/v1/baselines/e1/netflow", params={"uc": "UC5"}).status_code == 200
    assert client.get("/v1/baselines/e1/netflow", params={"uc": "UC1"}).status_code == 404
    assert client.get("/v1/baselines/e1/netflow").status_code == 404

    client.put("/v1/baselines/e1/netflow", json=baseline_body())
    response = client.get("/v1/baselines/e1/netflow")
    assert response.status_code == 200
    assert response.json()["uc"] == "UC1"


def test_sensitive_baseline_is_stored_but_not_returned(client_and_store):
    client, _store = client_and_store
    response = client.put("/v1/baselines/e1/netflow", json=baseline_body(dataClass="sensitive"))
    assert response.status_code == 200
    assert client.get("/v1/baselines/e1/netflow").status_code == 404


# --- error paths, wiring and startup ---------------------------------------


def test_health_is_503_when_backend_is_down(client_and_store):
    client, store = client_and_store
    store.healthy = lambda: False
    response = client.get("/v1/health")
    assert response.status_code == 503
    assert response.json()["detail"] == "QuestDB backend unavailable"


def test_unknown_alert_and_related_are_404(client_and_store):
    client, _store = client_and_store
    response = client.get("/v1/alerts/bundle--missing")
    assert response.status_code == 404
    assert response.json()["detail"] == "alert not found"
    response = client.get("/v1/related/bundle--missing", params={"window": 60})
    assert response.status_code == 404
    assert response.json()["detail"] == "alert not found"


def test_related_requires_positive_window(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    response = client.get(f"/v1/related/{messages[0]['payload']['id']}", params={"window": 0})
    assert response.status_code == 422


def test_window_tags_come_from_body_then_settings(client_and_store):
    client, _store = client_and_store
    window = {
        "signal": "netflow",
        "windowStart": "2027-01-10T10:00:00Z",
        "windowEnd": "2027-01-10T10:05:00Z",
        "features": {"events": 1},
    }
    client.put("/v1/windows/e1", json={"uc": "UC5", "dataClass": "public", "windows": [window]})
    item = client.get("/v1/windows/e1", params={"uc": "UC5"}).json()["items"][0]
    assert (item["uc"], item["dataClass"]) == ("UC5", "public")
    assert client.get("/v1/windows/e1", params={"uc": "UC1"}).json()["count"] == 0


def test_init_schema_with_retry_retries_then_gives_up(monkeypatch):
    from secanod_event_store import api
    from secanod_event_store.storage import QuestDBError

    sleeps = []
    monkeypatch.setattr(api.time, "sleep", sleeps.append)

    class Store:
        def __init__(self, failures):
            self.failures = failures
            self.calls = 0

        def init_schema(self):
            self.calls += 1
            if self.calls <= self.failures:
                raise QuestDBError("not ready")

    store = Store(failures=2)
    api.init_schema_with_retry(store, attempts=5, delay_seconds=0.5)
    assert store.calls == 3 and sleeps == [0.5, 0.5]

    store = Store(failures=10)
    with pytest.raises(QuestDBError):
        api.init_schema_with_retry(store, attempts=3, delay_seconds=0.5)
    assert store.calls == 3


def test_make_store_uses_settings():
    from secanod_event_store.api import make_store

    store = make_store(Settings(questdb_url="http://questdb.test:9000/", schema_file="x.sql"))
    try:
        assert str(store.client._client.base_url) == "http://questdb.test:9000"
        assert store.schema_file == Path("x.sql")
    finally:
        store.close()


def test_app_closes_the_store_it_created(monkeypatch):
    from secanod_event_store import api

    created = FakeStore()
    closed = []
    created.close = lambda: closed.append(True)
    monkeypatch.setattr(api, "make_store", lambda settings: created)
    with TestClient(create_app(settings=Settings())) as client:
        assert client.get("/v1/health").status_code == 200
    assert closed == [True]


def test_main_serves_on_configured_host_and_port(monkeypatch):
    from secanod_event_store import api

    seen = {}
    monkeypatch.setattr(api, "create_app", lambda: "app")
    monkeypatch.setattr(
        api.uvicorn, "run", lambda app, host, port: seen.update(app=app, host=host, port=port)
    )
    monkeypatch.setenv("API_HOST", "0.0.0.0")
    monkeypatch.setenv("API_PORT", "8000")
    api.main()
    assert seen == {"app": "app", "host": "0.0.0.0", "port": 8000}


def feedback_body(feedback_id, feedback_type, alert_id=None, rule_id=None, data_class=None):
    payload = {
        "feedbackId": feedback_id,
        "uc": "UC1",
        "type": feedback_type,
        "operator": "analyst-1",
    }
    if data_class is not None:
        payload["dataClass"] = data_class
    if feedback_type == "false_positive":
        payload.update({"alertId": alert_id, "reason": "benign scanner"})
    else:
        payload.update(
            {
                "window": {"start": "2027-01-10T10:00:00Z", "end": "2027-01-10T10:05:00Z"},
                "entity": {"ip": "192.0.2.20"},
                "expected": {"ruleId": rule_id},
                "evidenceRef": "evidence://synthetic/fn-1",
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


def test_feedback_post_stores_false_positive_with_rule_derived_from_alert(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    body = feedback_body("fb-api-fp-1", "false_positive", alert_id=messages[2]["payload"]["id"])
    response = client.post("/v1/feedback", json=body)
    assert response.status_code == 200
    assert response.json() == {"feedbackId": "fb-api-fp-1", "written": 1, "duplicate": False}
    assert len(store.feedback) == 1
    assert store.feedback[0].rule_id == "44"
    assert store.feedback[0].alert_id == messages[2]["payload"]["id"]


def test_feedback_post_is_idempotent(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    body = feedback_body("fb-api-fp-dup", "false_positive", alert_id=messages[2]["payload"]["id"])
    assert client.post("/v1/feedback", json=body).json()["written"] == 1
    response = client.post("/v1/feedback", json=body)
    assert response.status_code == 200
    assert response.json() == {"feedbackId": "fb-api-fp-dup", "written": 0, "duplicate": True}
    assert len(store.feedback) == 1


def test_feedback_post_stores_false_negative_and_rule_summary_reads_counts(client_and_store):
    client, store = client_and_store
    fn = feedback_body("fb-api-fn-1", "false_negative", rule_id="44")
    response = client.post("/v1/feedback", json=fn)
    assert response.status_code == 200
    assert response.json()["written"] == 1

    response = client.get("/v1/rules/44/feedback", params={"uc": "UC1"})
    assert response.status_code == 200
    data = response.json()
    assert data["ruleId"] == "44"
    assert data["counts"] == {"falsePositive": 0, "falseNegative": 1, "total": 1}
    assert data["count"] == 1
    assert data["items"][0]["feedbackId"] == "fb-api-fn-1"
    assert data["items"][0]["type"] == "false_negative"
    assert data["items"][0]["payload"]["entity"] == {"ip": "192.0.2.20"}


def test_feedback_summary_includes_both_feedback_types_and_honours_uc(client_and_store):
    client, store = client_and_store
    messages = seed_alerts(store)
    client.post(
        "/v1/feedback",
        json=feedback_body("fb-api-fp-2", "false_positive", alert_id=messages[2]["payload"]["id"]),
    )
    client.post("/v1/feedback", json=feedback_body("fb-api-fn-2", "false_negative", rule_id="44"))

    data = client.get("/v1/rules/44/feedback").json()
    assert data["counts"] == {"falsePositive": 1, "falseNegative": 1, "total": 2}
    assert data["count"] == 2
    assert client.get("/v1/rules/44/feedback", params={"uc": "UC9"}).json()["counts"]["total"] == 0


def test_feedback_rejects_invalid_payload_and_unknown_alert_reference(client_and_store):
    client, store = client_and_store
    invalid = feedback_body("fb-invalid", "false_positive", alert_id="bundle--missing")
    del invalid["payload"]["reason"]
    response = client.post("/v1/feedback", json=invalid)
    assert response.status_code == 422
    assert "reason" in response.json()["detail"]

    unknown = feedback_body("fb-unknown-alert", "false_positive", alert_id="bundle--missing")
    response = client.post("/v1/feedback", json=unknown)
    assert response.status_code == 422
    assert response.json()["detail"] == "false-positive feedback references an unknown alert"
    assert store.feedback == []


def test_feedback_summary_rejects_nonpositive_limit(client_and_store):
    client, _store = client_and_store
    assert client.get("/v1/rules/44/feedback", params={"limit": 0}).status_code == 422


def test_make_store_wires_retention_policy():
    policy = parse_retention_policy('[{"dataClass":"internal","ttlSeconds":60}]')
    store = make_store(Settings(retention_policy=policy))
    try:
        assert store.retention_policy == policy
    finally:
        store.close()


def test_retention_sweep_loop_runs_without_blocking_the_event_loop():
    async def run():
        swept = asyncio.Event()

        class Store:
            def sweep_retention(self):
                swept.set()
                return {}

        task = asyncio.create_task(retention_sweep_loop(Store(), 3600))
        try:
            await asyncio.wait_for(swept.wait(), timeout=1)
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    asyncio.run(run())


def test_retention_sweep_loop_logs_backend_failure_and_continues():
    async def run():
        swept = asyncio.Event()
        calls = 0

        class Store:
            def sweep_retention(self):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise QuestDBError("backend unavailable")
                swept.set()
                return {}

        task = asyncio.create_task(retention_sweep_loop(Store(), 0.001))
        try:
            await asyncio.wait_for(swept.wait(), timeout=1)
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    asyncio.run(run())
