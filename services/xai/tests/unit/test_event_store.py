from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime

import httpx

from secanod_xai.bus import InMemoryBus
from secanod_xai.config import load_config
from secanod_xai.event_store import EventStoreClient, EventStoreConfig, EventStoreError
from secanod_xai.evidence import EvidenceBuilder, InMemoryAlertIndex, RuleCatalogue
from secanod_xai.intake import load_inputs
from secanod_xai.models import AlertKind
from secanod_xai.service import XaiService


def _fixture_alerts():
    return load_inputs(["tests/fixtures/d1/a1"])[0], load_inputs(["tests/fixtures/d1/a3"])[0]


def _stored_record(alert):
    return {
        "stixId": alert.alert_id,
        "timestamp": "2023-11-14T22:13:21.500000Z",
        "ruleId": alert.rule_id,
        "priority": alert.priority,
        "src": alert.source_ip,
        "dst": alert.destination_ip,
        "uc": alert.uc,
        "dataClass": "DC1",
        "bundle": alert.raw,
    }


def _client(handler, **kwargs):
    transport = httpx.MockTransport(handler)
    http = httpx.Client(transport=transport, base_url="http://event-store.test")
    return EventStoreClient(
        EventStoreConfig(
            base_url="http://event-store.test",
            timeout_seconds=kwargs.get("timeout_seconds", 1.0),
            history_limit=kwargs.get("history_limit", 20),
            cache_ttl_seconds=kwargs.get("cache_ttl_seconds", 5.0),
        ),
        client=http,
    )


def test_related_endpoint_records_are_returned_as_stored_alerts():
    related, target = _fixture_alerts()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(200, json={"items": [_stored_record(related)], "count": 1})
        if request.url.path in {"/v1/alerts", "/v1/detections"}:
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    stored = _client(handler).history(target, 300)
    assert tuple(item.alert_id for item in stored) == (related.alert_id,)
    assert stored[0].kind == AlertKind.RULE_ALERT


def test_related_limit_is_forwarded_to_the_related_endpoint():
    _, target = _fixture_alerts()
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            seen.append(dict(request.url.params))
            return httpx.Response(200, json={"items": [], "count": 12})
        if request.url.path in {"/v1/alerts", "/v1/detections"}:
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    result = _client(handler).history_result(target, 300, related_limit=2)

    assert seen == [{"window": "300", "limit": "2"}]
    assert result.total == 12


def test_bounded_related_response_prefers_the_pre_cap_total_over_returned_rows():
    related, target = _fixture_alerts()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(
                200,
                json={
                    "items": [_stored_record(related)],
                    "count": 1,
                    "total": 12,
                    "truncated": True,
                },
            )
        if request.url.path in {"/v1/alerts", "/v1/detections"}:
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    result = _client(handler).history_result(target, 300, related_limit=1)

    assert result.total == 12
    assert tuple(item.alert_id for item in result.alerts) == (related.alert_id,)


def test_time_entity_search_builds_history_when_source_alert_is_not_stored_yet():
    related, target = _fixture_alerts()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(404, json={"error": "unknown alert"})
        if request.url.path == "/v1/alerts":
            return httpx.Response(200, json={"items": [_stored_record(related)], "count": 1})
        if request.url.path == "/v1/detections":
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    stored = _client(handler).history(target, 300)
    assert tuple(item.alert_id for item in stored) == (related.alert_id,)


def test_evidence_builder_merges_event_store_history_into_element_four():
    related, target = _fixture_alerts()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(404, json={"error": "unknown alert"})
        if request.url.path == "/v1/alerts":
            return httpx.Response(200, json={"items": [_stored_record(related)], "count": 1})
        if request.url.path == "/v1/detections":
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    builder = EvidenceBuilder(
        RuleCatalogue("config/rule-catalogue.yaml"),
        300,
        _client(handler),
    )
    evidence = builder.build(target, InMemoryAlertIndex([target]))
    assert related.alert_id in evidence.related_alert_ids
    stored_items = [item for item in evidence.items if item.evidence_type == "stored-alert"]
    assert [item.ref for item in stored_items] == [related.alert_id]
    assert any(
        item.evidence_type == "related-rule-trace" and item.ref == related.alert_id for item in evidence.items
    )


def test_event_store_failure_degrades_to_in_memory_evidence_with_visible_status():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "unavailable"})

    _, target = _fixture_alerts()
    builder = EvidenceBuilder(
        RuleCatalogue("config/rule-catalogue.yaml"),
        300,
        _client(handler),
    )
    evidence = builder.build(target, InMemoryAlertIndex([target]))
    assert any(item.evidence_type == "event-store-status" for item in evidence.items)


def test_detection_records_are_part_of_stored_history():
    _, target = _fixture_alerts()
    message = json.loads(open("tests/fixtures/o5-detection.json", encoding="utf-8").read())
    payload = message["payload"]
    record = {
        "eventId": message["eventId"],
        "detectionId": payload["detectionId"],
        "timestamp": message["timestamp"],
        "label": payload["label"],
        "confidence": payload["confidence"],
        "entity": payload["entity"],
        "uc": payload["uc"],
        "dataClass": payload.get("dataClass", "DC2"),
        "payload": payload,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(404, json={"error": "unknown alert"})
        if request.url.path == "/v1/alerts":
            return httpx.Response(200, json={"items": [], "count": 0})
        if request.url.path == "/v1/detections":
            return httpx.Response(200, json={"items": [record], "count": 1})
        return httpx.Response(404, json={"error": "not found"})

    stored = _client(handler).history(target, 300)
    assert tuple(item.alert_id for item in stored) == (payload["detectionId"],)
    assert stored[0].kind == AlertKind.DETECTION


def test_service_report_element_four_is_filled_from_stored_event_store_data(tmp_path):
    related, target = _fixture_alerts()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(404, json={"error": "unknown alert"})
        if request.url.path == "/v1/alerts":
            return httpx.Response(200, json={"items": [_stored_record(related)], "count": 1})
        if request.url.path == "/v1/detections":
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    base = load_config(env={"XAI_CONFIG_FILE": str(tmp_path / "absent.yaml"), "XAI_UC": "UC5"})
    config = replace(
        base,
        event_store=EventStoreConfig("http://event-store.test", 1.0, 20),
    )
    service = XaiService(config, InMemoryBus())
    service.evidence_builder.event_store = _client(handler)
    report = service.process_alert(target, InMemoryAlertIndex([target]))
    assert related.alert_id in report["payload"]["elements"]["relatedAlerts"]
    assert any(item["type"] == "stored-alert" for item in report["payload"]["evidence"])


def test_malformed_alert_record_is_an_event_store_error():
    _, target = _fixture_alerts()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(200, json={"items": [{"stixId": "bad"}], "count": 1})
        if request.url.path in {"/v1/alerts", "/v1/detections"}:
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    try:
        _client(handler).history(target, 300)
    except EventStoreError as exc:
        assert "malformed" in str(exc) or "misses" in str(exc)
    else:
        raise AssertionError("malformed stored record did not raise EventStoreError")


def test_malformed_detection_payload_is_an_event_store_error():
    _, target = _fixture_alerts()
    record = {
        "eventId": "evt-bad-detection",
        "detectionId": "bad-detection",
        "timestamp": "2023-11-14T22:13:21.500000Z",
        "label": "bad",
        "confidence": 0.5,
        "entity": "192.0.2.20",
        "uc": "UC5",
        "dataClass": "DC2",
        "payload": "not-an-object",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(404, json={"error": "unknown alert"})
        if request.url.path == "/v1/alerts":
            return httpx.Response(200, json={"items": [], "count": 0})
        if request.url.path == "/v1/detections":
            return httpx.Response(200, json={"items": [record], "count": 1})
        return httpx.Response(404, json={"error": "not found"})

    try:
        _client(handler).history(target, 300)
    except EventStoreError as exc:
        assert "misses" in str(exc) or "malformed" in str(exc)
    else:
        raise AssertionError("malformed stored detection did not raise EventStoreError")


def test_bounded_entity_cache_reduces_repeated_search_round_trips():
    _, target = _fixture_alerts()
    nearby = replace(target, timestamp=target.timestamp + 10)
    search_requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/v1/related/"):
            return httpx.Response(404, json={"error": "unknown alert"})
        if request.url.path in {"/v1/alerts", "/v1/detections"}:
            search_requests.append(request.url.path)
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    client = _client(handler)
    first = client.history_result(target, 300)
    second = client.history_result(nearby, 300)

    assert first == second
    entity_count = len(tuple(filter(None, (target.source_ip, target.destination_ip))))
    assert len(search_requests) == entity_count * 2
    assert len(search_requests) < entity_count * 4


def test_cached_entity_history_preserves_evidence_and_report_content(tmp_path):
    related, target = _fixture_alerts()

    inside = _stored_record(related)
    outside_alert = load_inputs(["tests/fixtures/d1/a2"])[0]
    outside_exact_window = dict(_stored_record(outside_alert), timestamp="2023-11-14T22:19:00.000000Z")

    def epoch(value: str) -> float:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(404, json={"error": "unknown alert"})
        if request.url.path == "/v1/alerts":
            range_start = epoch(request.url.params["from"])
            range_end = epoch(request.url.params["to"])
            items = [
                record
                for record in (inside, outside_exact_window)
                if range_start <= epoch(record["timestamp"]) <= range_end
            ]
            return httpx.Response(200, json={"items": items, "count": len(items)})
        if request.url.path == "/v1/detections":
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    base = load_config(env={"XAI_CONFIG_FILE": str(tmp_path / "absent.yaml"), "XAI_UC": "UC5"})
    config = replace(base, event_store=EventStoreConfig("http://event-store.test", 1.0, 20))
    cached_service = XaiService(config, InMemoryBus())
    direct_service = XaiService(config, InMemoryBus())
    cached_service.evidence_builder.event_store = _client(handler)
    direct_service.evidence_builder.event_store = _client(handler, cache_ttl_seconds=0)

    cached_history = cached_service.evidence_builder.event_store.history_result(target, 300)
    direct_history = direct_service.evidence_builder.event_store.history_result(target, 300)
    assert [item.alert_id for item in cached_history.alerts] == [
        item.alert_id for item in direct_history.alerts
    ]

    cached_report = cached_service.process_alert(target, InMemoryAlertIndex([target]))
    direct_report = direct_service.process_alert(target, InMemoryAlertIndex([target]))

    for key in ("elements", "evidence"):
        assert cached_report["payload"][key] == direct_report["payload"][key]
    assert (
        cached_report["payload"]["elements"]["relatedAlerts"]
        == direct_report["payload"]["elements"]["relatedAlerts"]
    )


def test_cached_entity_history_covers_fractional_exact_window_edges():
    related, target = _fixture_alerts()
    width = 300
    center = (int(target.timestamp // width) + 1) * width - 0.05
    target = replace(target, timestamp=center)
    edge = dict(_stored_record(related))
    edge["timestamp"] = datetime.fromtimestamp(center + width + 0.5, UTC).isoformat().replace("+00:00", "Z")

    def epoch(value: str) -> float:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/v1/related/"):
            return httpx.Response(404, json={"error": "unknown alert"})
        if request.url.path == "/v1/alerts":
            range_start = epoch(request.url.params["from"])
            range_end = epoch(request.url.params["to"])
            items = [edge] if range_start <= epoch(edge["timestamp"]) <= range_end else []
            return httpx.Response(200, json={"items": items, "count": len(items)})
        if request.url.path == "/v1/detections":
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    cached = _client(handler).history_result(target, 300.9)
    direct = _client(handler, cache_ttl_seconds=0).history_result(target, 300.9)

    assert (
        [item.alert_id for item in cached.alerts]
        == [item.alert_id for item in direct.alerts]
        == [related.alert_id]
    )
