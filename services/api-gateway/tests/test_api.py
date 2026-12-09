from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from secanod_api_gateway import service as service_module
from secanod_api_gateway.event_store import (
    AlertNotFoundError,
    EventStoreClient,
    EventStoreError,
    EventStoreValidationError,
)
from secanod_api_gateway.service import create_app
from secanod_api_gateway.stubs.event_store import record_from_bundle
from secanod_api_gateway.xai_report_producer import synthetic_report
from tests.conftest import UpstreamEventStore, load_fixture, make_config, route_event_store_to

OPERATOR_KEY = "operator-test-credential"
ADMIN_KEY = "admin-test-credential"


def key_entry(name: str, role: str, secret: str) -> dict[str, str]:
    return {
        "name": name,
        "role": role,
        "api_key_hash": hashlib.sha256(secret.encode("utf-8")).hexdigest(),
    }


def auth_settings(*, read_requires_auth: bool = False) -> dict[str, Any]:
    return {
        "read_requires_auth": read_requires_auth,
        "keys": [
            key_entry("operator", "operator", OPERATOR_KEY),
            key_entry("admin", "admin", ADMIN_KEY),
        ],
    }


def make_auth_config(**kwargs: Any):
    return make_config(api={"auth": auth_settings(**kwargs)})


def rule_feedback_item(feedback_id: str, feedback_type: str, rule_id: str) -> dict[str, Any]:
    item = {
        "feedbackId": feedback_id,
        "timestamp": "2027-01-10T10:06:00Z",
        "type": feedback_type,
        "alertId": "bundle--11111111-1111-4111-8111-111111111111"
        if feedback_type == "false_positive"
        else None,
        "ruleId": rule_id,
        "uc": "UC5",
        "dataClass": "internal",
        "reason": "benign scanner" if feedback_type == "false_positive" else None,
        "evidenceRef": None if feedback_type == "false_positive" else "evidence://synthetic/fn",
        "payload": {"feedbackId": feedback_id, "type": feedback_type},
    }
    if feedback_type == "false_negative":
        item["payload"].update(
            {
                "window": {"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"},
                "entity": {"ip": "192.0.2.20"},
                "expected": {"ruleId": rule_id},
                "evidenceRef": "evidence://synthetic/fn",
            }
        )
    return item


def rule_feedback_body(rule_id: str = "20") -> dict[str, Any]:
    items = [
        rule_feedback_item("fb-summary-fp", "false_positive", rule_id),
        rule_feedback_item("fb-summary-fn", "false_negative", rule_id),
    ]
    return {
        "ruleId": rule_id,
        "counts": {"falsePositive": 1, "falseNegative": 1, "total": 2},
        "items": items,
        "count": 2,
    }


class FakeEventStore:
    def __init__(self):
        self.record = record_from_bundle(load_fixture(), "UC5")
        self.filters = None
        self.store_up = True
        self.feedback_envelope = None
        self.events = []
        self.validation_error = None
        self.written = 1
        self.duplicate = False

    async def list_alerts(self, **filters: Any):
        self.filters = filters
        return {"items": [self.record], "count": 1}

    async def get_alert(self, stix_id: str):
        if stix_id != self.record["stixId"]:
            raise AlertNotFoundError(stix_id)
        return self.record

    async def stats(self, **params: Any):
        return {"total": 1, "by_rule": {"20": 1}, "by_priority": {"high": 1}, "params": params}

    async def healthy(self):
        return self.store_up

    async def submit_feedback(self, envelope: dict[str, Any]):
        self.feedback_envelope = envelope
        self.events.append("store")
        if self.validation_error is not None:
            raise self.validation_error
        return {
            "feedbackId": envelope["payload"]["feedbackId"],
            "written": self.written,
            "duplicate": self.duplicate,
        }

    async def rule_feedback(self, rule_id: str, **params: Any):
        self.rule_feedback_query = (rule_id, params)
        if getattr(self, "rule_feedback_error", None) is not None:
            raise self.rule_feedback_error
        return getattr(self, "rule_feedback_response", rule_feedback_body(rule_id))


class EventStoreProbeGuard(FakeEventStore):
    def __init__(self):
        super().__init__()
        self.healthy_calls = 0

    async def healthy(self):
        self.healthy_calls += 1
        raise AssertionError("/livez must not call the Event Store")


@pytest.fixture
def client():
    store = FakeEventStore()
    app = create_app(make_config(), event_store=store, start_background=False)
    with TestClient(app) as test_client:
        test_client.store = store
        yield test_client


def test_list_alerts_proxies_event_store_filters(client):
    response = client.get("/v1/alerts", params={"entity": "192.168.21.225", "rule": "20", "priority": "high"})
    assert response.status_code == 200
    body = response.json()
    assert body["items"][0]["stixId"] == client.store.record["stixId"]
    assert client.store.filters["entity"] == "192.168.21.225"
    assert client.store.filters["rule"] == "20"


def test_get_alert_by_stix_id(client):
    stix_id = client.store.record["stixId"]
    response = client.get(f"/v1/alerts/{stix_id}")
    assert response.status_code == 200
    assert response.json()["bundle"]["id"] == stix_id


def test_alert_includes_xai_link_and_report_opens_when_report_exists(client):
    record = client.store.record
    report = synthetic_report(record["bundle"], "UC5")
    client.app.state.xai_index.add(json.dumps(report).encode("utf-8"))
    report_id = report["payload"]["reportId"]

    detail = client.get(f"/v1/alerts/{record['stixId']}")
    assert detail.status_code == 200
    assert detail.json()["xai_report_ref"] == report_id
    assert detail.json()["xai_report_url"] == f"/v1/xai/{report_id}"

    listed = client.get("/v1/alerts")
    assert listed.status_code == 200
    assert listed.json()["items"][0]["xai_report_url"] == f"/v1/xai/{report_id}"

    opened = client.get(detail.json()["xai_report_url"])
    assert opened.status_code == 200
    assert opened.json() == report
    assert opened.json()["payload"]["alertRef"] == record["stixId"]


def test_missing_xai_report_is_404(client):
    response = client.get("/v1/xai/report--" + "0" * 40)
    assert response.status_code == 404
    assert response.json() == {"detail": "XAI report not found"}


def test_xai_report_read_uses_auth_when_reads_are_protected():
    store = FakeEventStore()
    app = create_app(make_auth_config(read_requires_auth=True), event_store=store, start_background=False)
    report = synthetic_report(store.record["bundle"], "UC5")
    app.state.xai_index.add(json.dumps(report).encode("utf-8"))
    report_id = report["payload"]["reportId"]

    with TestClient(app) as test_client:
        missing = test_client.get(f"/v1/xai/{report_id}")
        operator = test_client.get(f"/v1/xai/{report_id}", headers={"X-API-Key": OPERATOR_KEY})
        invalid = test_client.get(f"/v1/xai/{report_id}", headers={"X-API-Key": "wrong-test-credential"})

    assert missing.status_code == 401
    assert operator.status_code == 200
    assert operator.json()["payload"]["reportId"] == report_id
    assert invalid.status_code == 401


def test_get_missing_alert_is_404(client):
    response = client.get("/v1/alerts/bundle--00000000-0000-4000-8000-000000000000")
    assert response.status_code == 404


def test_stats_health_and_config(client):
    stats = client.get("/v1/stats", params={"group": "rule,priority"})
    assert stats.status_code == 200
    assert stats.json()["by_rule"]["20"] == 1

    health = client.get("/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "up"
    assert health.json()["enabled_sources"] == ["rule-alerts"]

    config = client.get("/v1/config")
    assert config.status_code == 200
    body = config.json()
    assert body["uc"] == "UC5"
    assert body["sources"]["rule-alerts"]["enabled"] is True
    assert body["api"]["read_only"] is True


def test_degraded_health_when_event_store_unavailable(client):
    client.store.store_up = False
    response = client.get("/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_anonymous_write_methods_are_rejected(client, method):
    for path in ("/v1/alerts", "/v1/config", "/v1/feedback"):
        kwargs = {"json": {}} if method in ("post", "put", "patch") else {}
        response = client.request(method.upper(), path, **kwargs)
        assert response.status_code == 401
        assert response.json() == {"detail": "authentication required"}


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_write_methods_are_rejected_in_poc(method):
    app = create_app(make_auth_config(), event_store=FakeEventStore(), start_background=False)
    with TestClient(app) as test_client:
        for path in ("/v1/alerts", "/v1/config", "/v1/feedback"):
            kwargs = {"json": {}} if method in ("post", "put", "patch") else {}
            response = test_client.request(method.upper(), path, headers={"X-API-Key": ADMIN_KEY}, **kwargs)
            assert response.status_code == 405
            assert response.json() == {"detail": "the POC API is read-only"}


@pytest.mark.parametrize("path", ["/v1/alerts", "/v1/alerts/{alertId}", "/v1/stats", "/v1/config"])
def test_protected_reads_accept_authenticated_roles(path):
    store = FakeEventStore()
    app = create_app(make_auth_config(read_requires_auth=True), event_store=store, start_background=False)
    path = path.replace("{alertId}", store.record["stixId"])
    with TestClient(app) as test_client:
        missing = test_client.get(path)
        operator = test_client.get(path, headers={"X-API-Key": OPERATOR_KEY})
        admin = test_client.get(path, headers={"X-API-Key": ADMIN_KEY})
        invalid = test_client.get(path, headers={"X-API-Key": "wrong-test-credential"})

    assert missing.status_code == 401
    assert missing.json() == {"detail": "authentication required"}
    assert operator.status_code == 200
    assert admin.status_code == 200
    assert invalid.status_code == 401
    assert invalid.json() == {"detail": "invalid API key"}


def test_health_stays_open_when_reads_require_auth():
    app = create_app(
        make_auth_config(read_requires_auth=True), event_store=FakeEventStore(), start_background=False
    )
    with TestClient(app) as test_client:
        response = test_client.get("/v1/health")
    assert response.status_code == 200


def test_livez_is_public_dependency_free_and_excluded_from_openapi():
    store = EventStoreProbeGuard()
    app = create_app(
        make_auth_config(read_requires_auth=True),
        event_store=store,
        start_background=False,
    )
    with TestClient(app) as test_client:
        response = test_client.get("/livez")
        openapi = test_client.get("/openapi.json")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert store.healthy_calls == 0
    assert "/livez" not in openapi.json()["paths"]


def test_invalid_key_is_rejected_when_reads_are_public():
    app = create_app(make_auth_config(), event_store=FakeEventStore(), start_background=False)
    with TestClient(app) as test_client:
        response = test_client.get("/v1/alerts", headers={"X-API-Key": "wrong-test-credential"})
    assert response.status_code == 401
    assert response.json() == {"detail": "invalid API key"}


def test_roles_are_enforced_for_write_access():
    app = create_app(make_auth_config(), event_store=FakeEventStore(), start_background=False)
    with TestClient(app) as test_client:
        anonymous_feedback = test_client.post("/v1/feedback", json={})
        operator_feedback = test_client.post("/v1/feedback", json={}, headers={"X-API-Key": OPERATOR_KEY})
        operator_nested_feedback = test_client.post(
            "/v1/feedback/item", json={}, headers={"X-API-Key": OPERATOR_KEY}
        )
        operator_admin_write = test_client.post("/v1/config", json={}, headers={"X-API-Key": OPERATOR_KEY})
        admin_write = test_client.post("/v1/config", json={}, headers={"X-API-Key": ADMIN_KEY})

    assert anonymous_feedback.status_code == 401
    assert operator_feedback.status_code == 405
    assert operator_nested_feedback.status_code == 405
    assert operator_admin_write.status_code == 403
    assert operator_admin_write.json() == {"detail": "insufficient permissions"}
    assert admin_write.status_code == 405


def test_list_alerts_maps_from_alias_and_passes_unset_filters_as_none(client):
    response = client.get("/v1/alerts", params={"from": "2023-05-09T00:00:00Z", "rule": "20", "bogus": "x"})
    assert response.status_code == 200
    assert client.store.filters == {
        "entity": None,
        "from": "2023-05-09T00:00:00Z",
        "to": None,
        "rule": "20",
        "priority": None,
        "uc": None,
    }


class FailingEventStore:
    async def list_alerts(self, **filters: Any):
        raise EventStoreError("event store unavailable: boom")

    async def get_alert(self, stix_id: str):
        raise EventStoreError("event store unavailable: boom")

    async def stats(self, **params: Any):
        raise EventStoreError("event store unavailable: boom")

    async def healthy(self):
        return False


@pytest.mark.parametrize("path", ["/v1/alerts", "/v1/alerts/bundle--abc", "/v1/stats"])
def test_event_store_failure_maps_to_502_bad_gateway(path):
    app = create_app(make_config(), event_store=FailingEventStore(), start_background=False)
    with TestClient(app) as test_client:
        response = test_client.get(path)
    assert response.status_code == 502
    assert response.json() == {"detail": "event store unavailable: boom"}


def test_default_event_store_client_uses_configured_url_and_timeout():
    app = create_app(make_config(), start_background=False)
    store = app.state.event_store
    assert isinstance(store, EventStoreClient)
    assert store.base_url == "http://event-store:8000"
    assert store.timeout_seconds == 1.0


@pytest.fixture
def upstream_client(monkeypatch):
    """Gateway API backed by the real EventStoreClient talking to an httpx.MockTransport."""

    upstream = UpstreamEventStore()
    route_event_store_to(monkeypatch, upstream)
    app = create_app(make_config(), start_background=False)
    with TestClient(app) as test_client:
        test_client.upstream = upstream
        yield test_client


def test_alert_query_reaches_event_store_without_empty_params(upstream_client):
    record = record_from_bundle(load_fixture(), "UC5")
    upstream_client.upstream.response = httpx.Response(200, json={"items": [record], "count": 1})

    response = upstream_client.get("/v1/alerts?from=2023-05-09T00:00:00Z&rule=")

    assert response.status_code == 200
    assert response.json()["items"][0]["stixId"] == record["stixId"]
    request = upstream_client.upstream.last
    assert request.url.path == "/v1/alerts"
    assert dict(request.url.params) == {"from": "2023-05-09T00:00:00Z"}


@pytest.mark.parametrize(
    ("upstream_response", "status", "detail"),
    [
        (httpx.Response(404), 404, "alert not found"),
        (httpx.Response(500), 502, "event store returned HTTP 500"),
        (httpx.Response(200, text="oops"), 502, "event store returned non-JSON data"),
        (httpx.Response(200, json=[]), 502, "event store alert response must be an object"),
    ],
    ids=["not-found", "upstream-500", "non-json", "non-object"],
)
def test_get_alert_maps_event_store_responses(upstream_client, upstream_response, status, detail):
    upstream_client.upstream.response = upstream_response

    response = upstream_client.get("/v1/alerts/bundle--abc")

    assert response.status_code == status
    assert response.json() == {"detail": detail}


def test_event_store_connection_failure_degrades_health_and_fails_reads(upstream_client):
    upstream_client.upstream.response = httpx.ConnectError("connection refused")

    health = upstream_client.get("/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "degraded"
    assert health.json()["event_store"] == "unavailable"

    stats = upstream_client.get("/v1/stats")
    assert stats.status_code == 502
    assert stats.json()["detail"].startswith("event store unavailable")


class FakeRunner:
    """Stand-in for the background runners that run until cancelled."""

    def __init__(self, config, *args, **kwargs):
        self.config = config
        self.args = args
        self.kwargs = kwargs
        self.started = False
        self.stop_called = False
        self.cancelled = False

    async def run(self) -> None:
        self.started = True
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled = True
            raise

    async def stop(self) -> None:
        self.stop_called = True


def install_runners(monkeypatch) -> dict[str, list[FakeRunner]]:
    created: dict[str, list[FakeRunner]] = {"health": [], "relay": [], "detection": [], "xai": []}

    def factory(kind):
        def build(config, *args, **kwargs):
            runner = FakeRunner(config, *args, **kwargs)
            created[kind].append(runner)
            return runner

        return build

    monkeypatch.setattr(service_module, "HealthPublisher", factory("health"))
    monkeypatch.setattr(service_module, "RuleAlertRelay", factory("relay"))
    monkeypatch.setattr(service_module, "DetectionRelay", factory("detection"))
    monkeypatch.setattr(service_module, "XaiReportIndex", factory("xai"))
    return created


def test_lifespan_starts_health_and_relay_and_stops_them_on_shutdown(monkeypatch):
    created = install_runners(monkeypatch)
    app = create_app(make_config(), event_store=FakeEventStore())

    with TestClient(app) as test_client:
        assert test_client.get("/v1/config").status_code == 200
        runners = created["health"] + created["relay"] + created["xai"]
        assert len(runners) == 3
        assert all(runner.started for runner in runners)

    assert all(runner.stop_called and runner.cancelled for runner in runners)


def test_lifespan_starts_detection_relay_and_shares_its_cache_when_enabled(monkeypatch):
    created = install_runners(monkeypatch)
    config = make_config(
        sources={
            "rule-alerts": {"enabled": True, "topic": "secanod.int.rule-alerts"},
            "detections": {"enabled": True, "topic": "secanod.int.detections"},
        }
    )
    app = create_app(config, event_store=FakeEventStore())

    with TestClient(app) as test_client:
        assert test_client.get("/v1/health").json()["enabled_sources"] == ["rule-alerts", "detections"]
        assert len(created["detection"]) == 1
        assert len(created["relay"]) == 1
        cache = created["detection"][0].args[0]
        assert created["relay"][0].kwargs["detections"] is cache

    runners = created["health"] + created["detection"] + created["relay"]
    assert all(runner.stop_called and runner.cancelled for runner in runners)


def test_lifespan_skips_relay_when_rule_alerts_disabled(monkeypatch):
    created = install_runners(monkeypatch)
    config = make_config(
        sources={
            "rule-alerts": {"enabled": False, "topic": "secanod.int.rule-alerts"},
            "detections": {"enabled": False, "topic": "secanod.int.detections"},
        }
    )
    app = create_app(config, event_store=FakeEventStore())

    with TestClient(app) as test_client:
        assert test_client.get("/v1/health").json()["enabled_sources"] == []

    assert len(created["health"]) == 1
    assert len(created["xai"]) == 1
    assert created["relay"] == []
    assert created["health"][0].stop_called
    assert created["xai"][0].stop_called


def test_lifespan_without_background_starts_no_runners(monkeypatch):
    created = install_runners(monkeypatch)
    app = create_app(make_config(), event_store=FakeEventStore(), start_background=False)

    with TestClient(app):
        pass

    assert created["health"] == []
    assert created["relay"] == []
    assert created["detection"] == []
    assert len(created["xai"]) == 1
    assert not created["xai"][0].started


def test_lifespan_skips_xai_index_runner_when_xai_disabled(monkeypatch):
    created = install_runners(monkeypatch)
    config = make_config(xai={"enabled": False, "topic": "secanod.int.xai", "max_entries": 10000})
    app = create_app(config, event_store=FakeEventStore())

    with TestClient(app) as test_client:
        assert test_client.get("/v1/health").status_code == 200

    assert len(created["health"]) == 1
    assert len(created["relay"]) == 1
    assert len(created["xai"]) == 1
    assert not created["xai"][0].started


class FakeFeedbackPublisher:
    def __init__(self, events):
        self.envelopes = []
        self.events = events
        self.error = None
        self.closed = False

    async def publish(self, envelope):
        self.envelopes.append(envelope)
        self.events.append("publish")
        if self.error is not None:
            raise self.error

    async def close(self):
        self.closed = True


@pytest.fixture
def feedback_client(monkeypatch):
    publishers = []
    events = []

    def factory(config):
        publisher = FakeFeedbackPublisher(events)
        publishers.append(publisher)
        return publisher

    monkeypatch.setattr(service_module, "FeedbackPublisher", factory)
    store = FakeEventStore()
    store.events = events
    config = make_config(api={"read_only": True, "feedback": True, "auth": auth_settings()})
    app = create_app(config, event_store=store, start_background=False)
    with TestClient(app) as test_client:
        test_client.headers["X-API-Key"] = OPERATOR_KEY
        test_client.store = store
        test_client.publisher = publishers[0]
        yield test_client


def feedback_request(feedback_type="false_positive", **changes):
    if feedback_type == "false_positive":
        body = {
            "feedbackId": "fb-api-fp",
            "type": "false_positive",
            "alertId": "bundle--11111111-1111-4111-8111-111111111111",
            "reason": "benign scanner",
            "operator": "analyst-1",
        }
    else:
        body = {
            "feedbackId": "fb-api-fn",
            "type": "false_negative",
            "window": {"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"},
            "entity": {"ip": "192.0.2.20"},
            "expected": {"ruleId": "20"},
            "evidenceRef": "evidence://synthetic/fn",
            "operator": "analyst-1",
        }
    body.update(changes)
    return body


def test_feedback_false_positive_is_stored_then_published(feedback_client):
    response = feedback_client.post("/v1/feedback", json=feedback_request())

    assert response.status_code == 200
    assert response.json() == {"feedbackId": "fb-api-fp", "written": 1, "duplicate": False}
    envelope = feedback_client.store.feedback_envelope
    assert envelope["eventType"] == "AlertFeedbackSubmitted"
    assert envelope["eventSource"] == "secanod.gateway"
    assert envelope["payload"]["uc"] == "UC5"
    assert envelope["payload"]["type"] == "false_positive"
    assert feedback_client.publisher.envelopes == [envelope]
    assert feedback_client.store.events == ["store", "publish"]


def test_feedback_false_negative_is_accepted_and_published(feedback_client):
    response = feedback_client.post("/v1/feedback", json=feedback_request("false_negative"))

    assert response.status_code == 200
    payload = feedback_client.publisher.envelopes[0]["payload"]
    assert payload["type"] == "false_negative"
    assert payload["window"]["end"] == "2023-05-09T00:05:00Z"
    assert payload["entity"] == {"ip": "192.0.2.20"}
    assert payload["expected"] == {"ruleId": "20"}
    assert payload["evidenceRef"] == "evidence://synthetic/fn"


def test_duplicate_feedback_is_still_published_for_at_least_once_retry(feedback_client):
    feedback_client.store.written = 0
    feedback_client.store.duplicate = True

    response = feedback_client.post("/v1/feedback", json=feedback_request())

    assert response.status_code == 200
    assert response.json() == {"feedbackId": "fb-api-fp", "written": 0, "duplicate": True}
    assert len(feedback_client.publisher.envelopes) == 1


def test_chunked_feedback_body_within_limit_is_stored_and_published(feedback_client):
    body = json.dumps(feedback_request(), separators=(",", ":")).encode("utf-8")
    chunks = [body[index : index + 13] for index in range(0, len(body), 13)]

    response = feedback_client.post(
        "/v1/feedback",
        content=iter(chunks),
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 200
    assert feedback_client.store.feedback_envelope is not None
    assert len(feedback_client.publisher.envelopes) == 1


def test_oversized_feedback_body_is_rejected_before_parsing_store_and_publish(feedback_client):
    body = feedback_request(extra="x" * (64 * 1024))

    response = feedback_client.post("/v1/feedback", json=body)

    assert response.status_code == 413
    assert response.json() == {"detail": "feedback request body exceeds 65536 bytes"}
    assert feedback_client.store.feedback_envelope is None
    assert feedback_client.publisher.envelopes == []


def test_oversized_chunked_feedback_body_is_rejected_before_store_and_publish(feedback_client):
    compact = json.dumps(feedback_request(), separators=(",", ":")).encode("utf-8")
    chunks = [compact[:-1], b" " * (64 * 1024), b"}"]

    response = feedback_client.post(
        "/v1/feedback",
        content=iter(chunks),
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json() == {"detail": "feedback request body exceeds 65536 bytes"}
    assert feedback_client.store.feedback_envelope is None
    assert feedback_client.publisher.envelopes == []


def test_invalid_feedback_is_rejected_before_store_and_publish(feedback_client):
    body = feedback_request(reason=None)
    response = feedback_client.post("/v1/feedback", json=body)

    assert response.status_code == 422
    assert feedback_client.store.feedback_envelope is None
    assert feedback_client.publisher.envelopes == []


def test_oversized_feedback_text_is_rejected_before_store_and_publish(feedback_client):
    response = feedback_client.post("/v1/feedback", json=feedback_request(reason="r" * 4001))

    assert response.status_code == 422
    assert any(
        error["loc"][-1] == "reason" and "at most 4000" in error["msg"] for error in response.json()["detail"]
    )
    assert feedback_client.store.feedback_envelope is None
    assert feedback_client.publisher.envelopes == []


def test_feedback_uc_mismatch_is_rejected(feedback_client):
    response = feedback_client.post("/v1/feedback", json=feedback_request(uc="UC1"))

    assert response.status_code == 422
    assert response.json() == {"detail": "feedback uc must match the gateway uc (UC5)"}
    assert feedback_client.publisher.envelopes == []


def test_event_store_feedback_validation_error_maps_to_422_without_publish(feedback_client):
    feedback_client.store.validation_error = EventStoreValidationError(
        "false-positive feedback references an unknown alert"
    )

    response = feedback_client.post("/v1/feedback", json=feedback_request())

    assert response.status_code == 422
    assert response.json() == {"detail": "false-positive feedback references an unknown alert"}
    assert feedback_client.publisher.envelopes == []


def test_feedback_publish_failure_reports_502_after_storage(feedback_client):
    from secanod_api_gateway.feedback import FeedbackPublishError

    feedback_client.publisher.error = FeedbackPublishError("feedback publication unavailable")

    response = feedback_client.post("/v1/feedback", json=feedback_request())

    assert response.status_code == 502
    assert response.json() == {"detail": "feedback stored but publication unavailable"}
    assert feedback_client.store.feedback_envelope is not None


def test_other_writes_remain_disabled_when_feedback_is_enabled(feedback_client):
    response = feedback_client.post("/v1/alerts", json={}, headers={"X-API-Key": ADMIN_KEY})

    assert response.status_code == 405
    assert response.json() == {"detail": "the POC API is read-only"}


def test_anonymous_feedback_is_rejected_when_feedback_is_enabled():
    config = make_config(api={"read_only": True, "feedback": True, "auth": auth_settings()})
    app = create_app(config, event_store=FakeEventStore(), start_background=False)

    with TestClient(app) as test_client:
        response = test_client.post("/v1/feedback", json=feedback_request())

    assert response.status_code == 401
    assert response.json() == {"detail": "authentication required"}


def test_feedback_endpoint_is_absent_when_feature_disabled():
    app = create_app(make_auth_config(), event_store=FakeEventStore(), start_background=False)

    with TestClient(app) as test_client:
        response = test_client.post(
            "/v1/feedback", json=feedback_request(), headers={"X-API-Key": OPERATOR_KEY}
        )

    assert response.status_code == 405


def test_rule_feedback_summary_proxies_false_positive_and_false_negative_items(feedback_client):
    response = feedback_client.get("/v1/rules/20/feedback", params={"uc": "UC5", "limit": 2})

    assert response.status_code == 200
    assert response.json() == rule_feedback_body()
    assert feedback_client.store.rule_feedback_query == ("20", {"uc": "UC5", "limit": 2})
    assert response.json()["counts"] == {"falsePositive": 1, "falseNegative": 1, "total": 2}
    assert {item["type"] for item in response.json()["items"]} == {"false_positive", "false_negative"}
    assert response.json()["items"][1]["payload"]["entity"] == {"ip": "192.0.2.20"}
    assert response.json()["items"][1]["payload"]["evidenceRef"] == "evidence://synthetic/fn"


def test_rule_feedback_summary_uses_read_auth_when_reads_are_protected():
    config = make_config(
        api={"read_only": True, "feedback": True, "auth": auth_settings(read_requires_auth=True)}
    )
    app = create_app(config, event_store=FakeEventStore(), start_background=False)

    with TestClient(app) as test_client:
        missing = test_client.get("/v1/rules/20/feedback")
        operator = test_client.get("/v1/rules/20/feedback", headers={"X-API-Key": OPERATOR_KEY})
        invalid = test_client.get("/v1/rules/20/feedback", headers={"X-API-Key": "wrong-test-credential"})

    assert missing.status_code == 401
    assert operator.status_code == 200
    assert invalid.status_code == 401


def test_rule_feedback_endpoint_is_absent_when_feedback_feature_is_disabled():
    app = create_app(make_auth_config(), event_store=FakeEventStore(), start_background=False)

    with TestClient(app) as test_client:
        response = test_client.get("/v1/rules/20/feedback", headers={"X-API-Key": OPERATOR_KEY})

    assert response.status_code == 405


def test_rule_feedback_rejects_invalid_limit_before_calling_event_store(feedback_client):
    response = feedback_client.get("/v1/rules/20/feedback", params={"limit": 0})

    assert response.status_code == 422
    assert not hasattr(feedback_client.store, "rule_feedback_query")


def test_rule_feedback_event_store_failure_maps_to_502(feedback_client):
    feedback_client.store.rule_feedback_error = EventStoreError("event store unavailable: boom")

    response = feedback_client.get("/v1/rules/20/feedback")

    assert response.status_code == 502
    assert response.json() == {"detail": "event store unavailable: boom"}
