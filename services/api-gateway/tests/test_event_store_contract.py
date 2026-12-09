from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from secanod_api_gateway.service import create_app
from secanod_api_gateway.stix import address_values, alert_timestamp, attack_object, priority_of, rule_id_of
from tests.conftest import UpstreamEventStore, load_fixture, make_config, route_event_store_to

ALERT_FIELDS = {"stixId", "timestamp", "ruleId", "priority", "src", "dst", "uc", "dataClass", "bundle"}
REQUIRED_ALERT_FIELDS = {"stixId", "timestamp", "ruleId", "priority", "uc", "dataClass", "bundle"}


def event_store_record() -> dict:
    bundle = load_fixture()
    attack = attack_object(bundle) or {}
    addresses = address_values(bundle)
    return {
        "stixId": bundle["id"],
        "timestamp": alert_timestamp(bundle),
        "ruleId": rule_id_of(attack),
        "priority": priority_of(bundle),
        "src": addresses[0] if addresses else None,
        "dst": addresses[1] if len(addresses) > 1 else None,
        "uc": "UC5",
        "dataClass": "internal",
        "bundle": bundle,
    }


@pytest.fixture
def upstream_client(monkeypatch):
    upstream = UpstreamEventStore()
    route_event_store_to(monkeypatch, upstream)
    app = create_app(make_config(api={"read_only": True, "feedback": True}), start_background=False)
    with TestClient(app) as test_client:
        test_client.upstream = upstream
        yield test_client


def test_gateway_alert_schema_matches_event_store_openapi_schema():
    app = create_app(make_config(api={"read_only": True, "feedback": True}), start_background=False)
    schemas = app.openapi()["components"]["schemas"]
    alert = schemas["AlertRecord"]
    assert set(alert["properties"]) == ALERT_FIELDS | {"xai_report_ref", "xai_report_url"}
    assert set(alert["required"]) == REQUIRED_ALERT_FIELDS
    assert "xai_report_ref" not in set(alert["required"])
    assert "xai_report_url" not in set(alert["required"])
    assert alert["properties"]["timestamp"]["type"] == "string"
    assert alert["properties"]["timestamp"]["format"] == "date-time"
    alert_list = schemas["AlertListResponse"]
    assert set(alert_list["properties"]) == {"items", "count"}
    assert set(alert_list["required"]) == {"items", "count"}


def test_list_alerts_passes_event_store_contract_records_through_gateway(upstream_client):
    record = event_store_record()
    upstream_client.upstream.response = httpx.Response(200, json={"items": [record], "count": 1})

    response = upstream_client.get("/v1/alerts")

    assert response.status_code == 200
    assert response.json() == {"items": [record], "count": 1}


def test_get_alert_passes_event_store_contract_record_through_gateway(upstream_client):
    record = event_store_record()
    upstream_client.upstream.response = httpx.Response(200, json=record)

    response = upstream_client.get(f"/v1/alerts/{record['stixId']}")

    assert response.status_code == 200
    assert response.json() == record


def test_rule_feedback_passes_event_store_contract_summary_through_gateway(upstream_client):
    items = [
        {
            "feedbackId": "fb-contract-fp",
            "timestamp": "2027-01-10T10:06:00Z",
            "type": "false_positive",
            "alertId": "bundle--abc",
            "ruleId": "20",
            "uc": "UC5",
            "dataClass": "internal",
            "reason": "benign scanner",
            "evidenceRef": None,
            "payload": {"feedbackId": "fb-contract-fp", "type": "false_positive"},
        },
        {
            "feedbackId": "fb-contract-fn",
            "timestamp": "2027-01-10T10:07:00Z",
            "type": "false_negative",
            "alertId": None,
            "ruleId": "20",
            "uc": "UC5",
            "dataClass": "internal",
            "reason": None,
            "evidenceRef": "evidence://synthetic/fn",
            "payload": {
                "feedbackId": "fb-contract-fn",
                "type": "false_negative",
                "window": {"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"},
                "entity": {"ip": "192.0.2.20"},
                "expected": {"ruleId": "20"},
                "evidenceRef": "evidence://synthetic/fn",
            },
        },
    ]
    summary = {
        "ruleId": "20",
        "counts": {"falsePositive": 1, "falseNegative": 1, "total": 2},
        "items": items,
        "count": 2,
    }
    upstream_client.upstream.response = httpx.Response(200, json=summary)

    response = upstream_client.get("/v1/rules/20/feedback", params={"uc": "UC5", "limit": 2})

    assert response.status_code == 200
    assert response.json() == summary
    assert upstream_client.upstream.last.url.path == "/v1/rules/20/feedback"
    assert dict(upstream_client.upstream.last.url.params) == {"uc": "UC5", "limit": "2"}
