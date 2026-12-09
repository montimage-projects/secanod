from __future__ import annotations

import json

import httpx
import pytest

from secanod_api_gateway.event_store import (
    AlertNotFoundError,
    EventStoreClient,
    EventStoreError,
    EventStoreValidationError,
)
from tests.conftest import UpstreamEventStore, route_event_store_to

BASE_URL = "http://event-store:8000"


@pytest.fixture
def upstream(monkeypatch) -> UpstreamEventStore:
    store = UpstreamEventStore()
    route_event_store_to(monkeypatch, store)
    return store


@pytest.fixture
def client() -> EventStoreClient:
    return EventStoreClient(BASE_URL, 1.5)


async def test_list_alerts_drops_unset_filters_and_strips_base_url_slash(upstream):
    upstream.response = httpx.Response(200, json={"items": [{"stixId": "bundle--1"}]})
    store = EventStoreClient(BASE_URL + "/", 1.5)

    result = await store.list_alerts(
        entity="192.168.21.225", rule="20", priority=None, uc="", **{"from": "2023-05-09T00:00:00Z"}
    )

    assert result == {"items": [{"stixId": "bundle--1"}]}
    request = upstream.last
    assert request.method == "GET"
    assert str(request.url).startswith(f"{BASE_URL}/v1/alerts?")
    assert dict(request.url.params) == {
        "entity": "192.168.21.225",
        "rule": "20",
        "from": "2023-05-09T00:00:00Z",
    }
    assert request.extensions["timeout"]["read"] == 1.5


@pytest.mark.parametrize("body", [[], {}, {"items": "not-a-list"}, {"items": None}])
async def test_list_alerts_rejects_response_without_items_list(upstream, client, body):
    upstream.response = httpx.Response(200, json=body)
    with pytest.raises(EventStoreError, match="items list"):
        await client.list_alerts()


async def test_get_alert_requests_alert_path(upstream, client):
    upstream.response = httpx.Response(200, json={"stixId": "bundle--abc"})

    assert await client.get_alert("bundle--abc") == {"stixId": "bundle--abc"}
    assert upstream.last.url.path == "/v1/alerts/bundle--abc"
    assert dict(upstream.last.url.params) == {}


async def test_get_alert_404_raises_alert_not_found(upstream, client):
    upstream.response = httpx.Response(404, json={"detail": "not found"})
    with pytest.raises(AlertNotFoundError) as excinfo:
        await client.get_alert("bundle--missing")
    assert isinstance(excinfo.value, EventStoreError)


async def test_get_alert_rejects_non_object_response(upstream, client):
    upstream.response = httpx.Response(200, json=["bundle--abc"])
    with pytest.raises(EventStoreError, match="alert response must be an object"):
        await client.get_alert("bundle--abc")


async def test_stats_forwards_only_set_params(upstream, client):
    upstream.response = httpx.Response(200, json={"total": 3})

    assert await client.stats(bucket=None, group="rule,priority") == {"total": 3}
    assert upstream.last.url.path == "/v1/stats"
    assert dict(upstream.last.url.params) == {"group": "rule,priority"}


async def test_stats_rejects_non_object_response(upstream, client):
    upstream.response = httpx.Response(200, json=[1, 2])
    with pytest.raises(EventStoreError, match="/v1/stats response must be an object"):
        await client.stats()


@pytest.mark.parametrize("status", [400, 500, 503])
async def test_http_error_status_raises_event_store_error(upstream, client, status):
    upstream.response = httpx.Response(status, text="boom")
    with pytest.raises(EventStoreError, match=f"HTTP {status}") as excinfo:
        await client.list_alerts()
    assert not isinstance(excinfo.value, AlertNotFoundError)


async def test_non_json_body_raises_event_store_error(upstream, client):
    upstream.response = httpx.Response(200, text="<html>proxy error</html>")
    with pytest.raises(EventStoreError, match="non-JSON"):
        await client.stats()


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectError("connection refused"),
        httpx.ConnectTimeout("connect timed out"),
        httpx.ReadTimeout("read timed out"),
    ],
    ids=["connect-error", "connect-timeout", "read-timeout"],
)
async def test_transport_errors_raise_event_store_unavailable(upstream, client, error):
    upstream.response = error
    with pytest.raises(EventStoreError, match="event store unavailable") as excinfo:
        await client.get_alert("bundle--abc")
    assert excinfo.value.__cause__ is error


async def test_healthy_probes_stats_endpoint(upstream, client):
    upstream.response = httpx.Response(200, json={"total": 0})

    assert await client.healthy() is True
    assert upstream.last.url.path == "/v1/stats"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500),
        httpx.Response(404),
        httpx.Response(200, text="not json"),
        httpx.ConnectError("connection refused"),
        httpx.ReadTimeout("read timed out"),
    ],
    ids=["http-500", "http-404", "non-json", "connect-error", "read-timeout"],
)
async def test_healthy_is_false_when_event_store_fails(upstream, client, response):
    upstream.response = response
    assert await client.healthy() is False


def feedback_envelope(feedback_id="fb-client-test"):
    return {
        "eventId": f"evt-{feedback_id}",
        "eventType": "AlertFeedbackSubmitted",
        "eventSource": "secanod.gateway",
        "timestamp": "2027-01-10T10:06:00Z",
        "specVersion": "1.0",
        "payload": {
            "feedbackId": feedback_id,
            "uc": "UC5",
            "type": "false_positive",
            "alertId": "bundle--abc",
            "reason": "benign scanner",
        },
    }


async def test_submit_feedback_posts_envelope_and_returns_store_result(upstream, client):
    upstream.response = httpx.Response(
        200, json={"feedbackId": "fb-client-test", "written": 1, "duplicate": False}
    )

    result = await client.submit_feedback(feedback_envelope())

    assert result == {"feedbackId": "fb-client-test", "written": 1, "duplicate": False}
    assert upstream.last.method == "POST"
    assert upstream.last.url.path == "/v1/feedback"
    assert json.loads(upstream.last.content.decode("utf-8")) == feedback_envelope()


async def test_submit_feedback_duplicate_result_is_accepted(upstream, client):
    upstream.response = httpx.Response(
        200, json={"feedbackId": "fb-client-test", "written": 0, "duplicate": True}
    )

    assert await client.submit_feedback(feedback_envelope()) == {
        "feedbackId": "fb-client-test",
        "written": 0,
        "duplicate": True,
    }


async def test_submit_feedback_422_raises_validation_error_with_upstream_detail(upstream, client):
    upstream.response = httpx.Response(
        422, json={"detail": "false-positive feedback references an unknown alert"}
    )

    with pytest.raises(EventStoreValidationError, match="unknown alert") as excinfo:
        await client.submit_feedback(feedback_envelope())
    assert isinstance(excinfo.value, EventStoreError)


@pytest.mark.parametrize(
    "body",
    [
        [],
        {"feedbackId": "fb-client-test", "written": True, "duplicate": False},
        {"feedbackId": "fb-client-test", "written": 2, "duplicate": False},
        {"feedbackId": "fb-client-test", "written": 1},
    ],
    ids=["non-object", "boolean-written", "invalid-written", "missing-duplicate"],
)
async def test_submit_feedback_rejects_malformed_store_response(upstream, client, body):
    upstream.response = httpx.Response(200, json=body)

    with pytest.raises(EventStoreError, match="/v1/feedback response"):
        await client.submit_feedback(feedback_envelope())


async def test_submit_feedback_http_error_and_transport_error_use_existing_mappings(upstream, client):
    upstream.response = httpx.Response(500, text="boom")
    with pytest.raises(EventStoreError, match="HTTP 500"):
        await client.submit_feedback(feedback_envelope())

    upstream.response = httpx.ConnectError("connection refused")
    with pytest.raises(EventStoreError, match="event store unavailable"):
        await client.submit_feedback(feedback_envelope())


def rule_feedback_body(rule_id="20"):
    items = [
        {
            "feedbackId": "fb-client-fp",
            "timestamp": "2027-01-10T10:06:00Z",
            "type": "false_positive",
            "alertId": "bundle--abc",
            "ruleId": rule_id,
            "uc": "UC5",
            "dataClass": "internal",
            "reason": "benign scanner",
            "evidenceRef": None,
            "payload": {"feedbackId": "fb-client-fp", "type": "false_positive"},
        },
        {
            "feedbackId": "fb-client-fn",
            "timestamp": "2027-01-10T10:07:00Z",
            "type": "false_negative",
            "alertId": None,
            "ruleId": rule_id,
            "uc": "UC5",
            "dataClass": "internal",
            "reason": None,
            "evidenceRef": "evidence://synthetic/fn",
            "payload": {"feedbackId": "fb-client-fn", "type": "false_negative"},
        },
    ]
    return {
        "ruleId": rule_id,
        "counts": {"falsePositive": 1, "falseNegative": 1, "total": 2},
        "items": items,
        "count": 2,
    }


async def test_rule_feedback_requests_rule_path_and_forwards_set_params(upstream, client):
    upstream.response = httpx.Response(200, json=rule_feedback_body())

    result = await client.rule_feedback("20", uc="UC5", limit=2)

    assert result == rule_feedback_body()
    assert upstream.last.method == "GET"
    assert upstream.last.url.path == "/v1/rules/20/feedback"
    assert dict(upstream.last.url.params) == {"uc": "UC5", "limit": "2"}


@pytest.mark.parametrize(
    "body",
    [
        [],
        {"ruleId": "20", "counts": {"falsePositive": 0, "falseNegative": 0, "total": 0}, "items": []},
        {
            "ruleId": "20",
            "counts": {"falsePositive": 1, "falseNegative": 1, "total": 1},
            "items": [],
            "count": 0,
        },
        {
            "ruleId": "20",
            "counts": {"falsePositive": 0, "falseNegative": 0, "total": 0},
            "items": [],
            "count": 1,
        },
        {
            "ruleId": "21",
            "counts": {"falsePositive": 0, "falseNegative": 0, "total": 0},
            "items": [],
            "count": 0,
        },
    ],
    ids=["non-object", "missing-count", "total-mismatch", "count-mismatch", "wrong-rule"],
)
async def test_rule_feedback_rejects_malformed_store_response(upstream, client, body):
    upstream.response = httpx.Response(200, json=body)

    with pytest.raises(EventStoreError, match="rule feedback response"):
        await client.rule_feedback("20")


async def test_rule_feedback_rejects_item_from_another_rule(upstream, client):
    body = rule_feedback_body()
    body["items"][0]["ruleId"] = "21"
    upstream.response = httpx.Response(200, json=body)

    with pytest.raises(EventStoreError, match="requested rule"):
        await client.rule_feedback("20")


async def test_rule_feedback_escapes_rule_id_in_upstream_path(upstream, client):
    rule_id = "a?b#c"
    upstream.response = httpx.Response(200, json=rule_feedback_body(rule_id))

    result = await client.rule_feedback(rule_id)

    assert result["ruleId"] == rule_id
    assert upstream.last.url.raw_path == b"/v1/rules/a%3Fb%23c/feedback"
