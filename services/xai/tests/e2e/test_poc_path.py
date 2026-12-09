from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import httpx

from secanod_xai.bus import InMemoryBus
from secanod_xai.event_store import EventStoreClient, EventStoreConfig
from secanod_xai.gateway_stub import GatewayStub
from secanod_xai.intake import load_inputs
from secanod_xai.service import XaiService
from secanod_xai.validation import validate_contract

FIXTURES = Path("tests/fixtures")


def _process_group(service, fixture_dir):
    alerts = load_inputs([fixture_dir], default_uc=service.config.uc)
    return alerts, service.process_alerts(alerts)


def test_xa_v1_v3_template_d1_end_to_end(service, bus):
    expected = {
        "a1": "mitm",
        "a2": "mitm",
        "a3": "heartbeat-flood",
        "a4": "unauthorised-access-connection-flood",
    }
    gateway = GatewayStub(bus, service.config.kafka.xai_topic)
    total = 0
    for attack, expected_cause in expected.items():
        alerts, reports = _process_group(service, FIXTURES / "d1" / attack)
        assert reports
        total += len(reports)
        for report in reports:
            validate_contract(report, "xai-report-o3.schema.json")
            payload = report["payload"]
            assert payload["mode"] == "template"
            assert len(payload["elements"]) >= 3
            assert payload["rootCause"]["label"] == expected_cause
            assert gateway.get_xai_by_alert_id(payload["alertRef"]) is not None
        if attack in {"a1", "a2"}:
            assert all(
                "man-in-the-middle" in report["payload"]["rootCause"]["summary"].lower() for report in reports
            )
    assert total == len(list((FIXTURES / "d1").rglob("*.stix.json")))
    assert len(bus.messages(service.config.kafka.xai_topic)) == total


def test_xa_2_3_playbook_reference_and_absence_reason_end_to_end(service, capsys):
    mapped_alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    mapped_report = service.process_alert(mapped_alert)
    mapped_next = mapped_report["payload"]["elements"]["nextStep"]
    assert mapped_next["playbookRef"] == "pb-t1499-block-dos-source"
    assert mapped_next["reasonIfNone"] is None
    validate_contract(mapped_report, "xai-report-o3.schema.json")

    unmapped_alert = load_inputs([FIXTURES / "d1" / "a2" / "icmp-redirect-rule20.stix.json"])[0]
    unmapped_report = service.process_alert(unmapped_alert)
    unmapped_next = unmapped_report["payload"]["elements"]["nextStep"]
    assert unmapped_next["playbookRef"] is None
    assert unmapped_next["reasonIfNone"] == (
        "no MITRE technique is available for rule 20; secAISOAR playbook mapping is not possible"
    )
    assert unmapped_next["reasonIfNone"] in capsys.readouterr().err
    validate_contract(unmapped_report, "xai-report-o3.schema.json")


def test_xa_2_3_absence_reason_is_logged_when_next_step_is_disabled(service, capsys):
    service.policy.default = {"nextStep": False}
    alert = load_inputs([FIXTURES / "d1" / "a2" / "icmp-redirect-rule20.stix.json"])[0]
    report = service.process_alert(alert)
    assert "nextStep" not in report["payload"]["elements"]
    reason = "no MITRE technique is available for rule 20; secAISOAR playbook mapping is not possible"
    assert reason in capsys.readouterr().err


def test_xa_v4_o5_detection_indicators_and_related_alerts(service, bus):
    heartbeat_alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    detection = load_inputs([FIXTURES / "o5-detection.json"])[0]
    reports = service.process_alerts([heartbeat_alert, detection])
    detection_report = next(
        report for report in reports if report["payload"]["alertRef"] == detection.alert_id
    )
    payload = detection_report["payload"]
    signals = payload["elements"]["signals"]
    signal_text = json.dumps(signals)
    assert "ocpp heartbeat rate" in signal_text
    assert "tcp session rate" in signal_text
    assert heartbeat_alert.alert_id in payload["elements"]["relatedAlerts"]
    assert payload["rootCause"]["label"] == "heartbeat-flood"
    validate_contract(detection_report, "xai-report-o3.schema.json")


def test_xa_2_1_element_four_end_to_end_from_stored_event_store_data(service):
    related = load_inputs([FIXTURES / "d1" / "a1"], default_uc="UC5")[0]
    target = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    stored_record = {
        "stixId": related.alert_id,
        "timestamp": "2023-11-14T22:13:21.500000Z",
        "ruleId": related.rule_id,
        "priority": related.priority,
        "src": related.source_ip,
        "dst": related.destination_ip,
        "uc": related.uc,
        "dataClass": "DC1",
        "bundle": related.raw,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/v1/related/{target.alert_id}":
            return httpx.Response(404, json={"error": "unknown alert"})
        if request.url.path == "/v1/alerts":
            return httpx.Response(200, json={"items": [stored_record], "count": 1})
        if request.url.path == "/v1/detections":
            return httpx.Response(200, json={"items": [], "count": 0})
        return httpx.Response(404, json={"error": "not found"})

    config = replace(
        service.config,
        event_store=EventStoreConfig("http://event-store.test", 1.0, 20),
    )
    configured = XaiService(config, publisher=InMemoryBus())
    configured.evidence_builder.event_store = EventStoreClient(
        config.event_store,
        client=httpx.Client(transport=httpx.MockTransport(handler), base_url=config.event_store.base_url),
    )
    report = configured.process_alert(target)
    payload = report["payload"]
    assert related.alert_id in payload["elements"]["relatedAlerts"]
    assert any(item["type"] == "stored-alert" for item in payload["evidence"])
    validate_contract(report, "xai-report-o3.schema.json")


def test_xa_v7_template_mode_is_local_when_llm_endpoint_is_external(config, monkeypatch):
    monkeypatch.setenv("XAI_LLM_BASE_URL", "https://llm.example.invalid/v1")
    from secanod_xai.config import load_config

    cfg = load_config()
    assert cfg.mode == "template"
    service = XaiService(cfg, publisher=InMemoryBus())
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc=cfg.uc)[0]
    report = service.process_alert(alert)
    assert report["payload"]["mode"] == "template"


def test_reprocessing_is_idempotent_by_report_and_event_id(service):
    alerts = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")
    first = service.process_alerts(alerts)
    second_service = XaiService(service.config, publisher=InMemoryBus())
    second = second_service.process_alerts(alerts)
    assert [item["payload"]["reportId"] for item in first] == [item["payload"]["reportId"] for item in second]
    assert [item["eventId"] for item in first] == [item["eventId"] for item in second]
