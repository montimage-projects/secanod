from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import httpx
from stix2validator import ValidationOptions, validate_instance

from conftest import (
    DETECTIONS_TOPIC,
    EVENT_STORE_URL,
    EVENTS_TOPIC,
    FEEDBACK_TOPIC,
    GATEWAY_URL,
    OUTBOUND_ALERTS_TOPIC,
    RULE_ALERTS_TOPIC,
    UC,
    XAI_TOPIC,
    kafka_messages,
    wait_until,
)


def _alert_id(bundle: dict) -> str:
    return str(bundle["id"])


def test_stack_is_healthy_and_replay_produces_alerts(client: httpx.Client, replay: dict) -> None:
    gateway = client.get(f"{GATEWAY_URL}/v1/health")
    store = client.get(f"{EVENT_STORE_URL}/v1/health")
    assert gateway.status_code == 200, gateway.text
    assert store.status_code == 200, store.text
    assert gateway.json()["status"] == "up", gateway.json()
    assert replay["topic"] == RULE_ALERTS_TOPIC
    assert replay["produced"] == replay["fixtureAlerts"] > 0
    assert replay["mmtSecurityReports"] == 1
    assert replay["stockMmtSecurityReports"] == 0
    assert set(replay["mmtRuleIds"]) == {"230"}
    assert set(replay["ruleIds"]) == {"230"}


def test_rule_alerts_produced_equal_accepted_equal_stored(client: httpx.Client, replay: dict) -> None:
    produced_ids = set(replay["alertIds"])

    def relayed_and_stored() -> bool:
        outbound = {_alert_id(item) for item in kafka_messages(OUTBOUND_ALERTS_TOPIC, timeout=0.8)}
        stored = client.get(f"{EVENT_STORE_URL}/v1/alerts", params={"uc": UC}).json().get("items", [])
        stored_ids = {str(item["stixId"]) for item in stored}
        return produced_ids <= outbound and produced_ids <= stored_ids

    wait_until(relayed_and_stored, timeout=30)
    outbound_messages = kafka_messages(OUTBOUND_ALERTS_TOPIC)
    outbound_ids = [_alert_id(item) for item in outbound_messages]
    stored_items = client.get(f"{EVENT_STORE_URL}/v1/alerts", params={"uc": UC}).json()["items"]
    stored_ids = [str(item["stixId"]) for item in stored_items]

    assert len(outbound_ids) == replay["produced"], "Gateway accepted count differs from fixture alert count"
    assert len(stored_ids) == replay["produced"], "Event Store stored count differs from fixture alert count"
    assert set(outbound_ids) == produced_ids
    assert set(stored_ids) == produced_ids


def test_engine_consumes_events_and_publishes_detections(replay: dict) -> None:
    del replay
    events = kafka_messages(EVENTS_TOPIC, timeout=0.8)
    assert events, (
        "no input on secanod.int.events: the documented Engine input is MMT event/session "
        "reports in envelope form, but current mmt-probe images write report files and no "
        "component main provides a secanod.int.events producer or contract fixture; this "
        "contract gap prevents a valid streaming detection check"
    )
    messages = kafka_messages(DETECTIONS_TOPIC, timeout=8)
    assert messages, (
        "no O5/O6/O7 envelope on secanod.int.detections although the documented input is "
        "present: secanod-llm-engine main has only offline CLI/local-file publication; "
        "streaming Kafka consumption/publication is the missing component feature mapped "
        "to LE-FR-01 and LE-1.6"
    )
    assert {str(message.get("eventType")) for message in messages} <= {
        "AnomalyClassified",
        "AptCampaignDetected",
        "IncidentPredicted",
    }
    assert all("detectionId" in message.get("payload", {}) for message in messages)


def test_xai_produces_one_report_per_rule_alert(replay: dict) -> None:
    expected = set(replay["alertIds"])

    def reports_available() -> bool:
        reports = kafka_messages(XAI_TOPIC, timeout=0.8)
        refs = {str(item.get("payload", {}).get("alertRef")) for item in reports}
        return expected <= refs

    wait_until(reports_available, timeout=30)
    reports = kafka_messages(XAI_TOPIC)
    refs = [str(item.get("payload", {}).get("alertRef")) for item in reports]
    assert len(refs) == len(expected), "XAI report count differs from rule-alert count"
    assert set(refs) == expected
    assert all(item.get("eventType") == "XaiReportGenerated" for item in reports)
    assert all(len(item.get("payload", {}).get("elements", {})) >= 3 for item in reports)


def test_xai_report_is_reachable_from_the_alert_through_gateway(replay: dict) -> None:
    del replay
    reports = kafka_messages(XAI_TOPIC, timeout=5)
    assert reports, "no XAI report available on secanod.int.xai"
    report_id = str(reports[0]["payload"]["reportId"])
    with httpx.Client(timeout=5) as client:
        response = client.get(f"{GATEWAY_URL}/v1/xai/{report_id}")
    assert response.status_code == 200, (
        "Gateway cannot serve the XAI report: GET /v1/xai/{reportId} returned "
        f"{response.status_code}; the missing component feature is GW-2.2"
    )


def test_gateway_serves_only_stix21_valid_bundles(client: httpx.Client, replay: dict) -> None:
    del replay
    response = client.get(f"{GATEWAY_URL}/v1/alerts")
    assert response.status_code == 200, (
        "Gateway GET /v1/alerts cannot pass real Event Store records through its documented "
        f"response model (HTTP {response.status_code}): the Gateway expects snake_case "
        "alert_time/stix_id/rule_id while the Event Store API returns camelCase "
        "timestamp/stixId/ruleId; the cross-component response-body contract is not aligned"
    )
    body = response.json()
    assert body["items"], "Gateway returned no alert bundles"
    invalid: list[str] = []
    for item in body["items"]:
        bundle = item["bundle"]
        result = validate_instance(bundle, ValidationOptions(version="2.1"))
        if not result.is_valid:
            invalid.append(f"{item['stixId']}: {result.errors}")
        attack = next(obj for obj in bundle["objects"] if obj.get("type") == "x-attack-type")
        priority = attack.get("extensions", {}).get("x-attack-type-ext", {}).get("priority")
        if priority not in {"critical", "high", "medium", "low"}:
            invalid.append(f"{item['stixId']}: invalid priority {priority!r}")
    assert not invalid, "; ".join(invalid)


def test_gateway_feedback_is_stored_per_rule_and_received_by_engine(client: httpx.Client, replay: dict) -> None:
    alert_id = replay["alertIds"][0]
    fp_id = f"fp-int-{uuid.uuid4()}"
    fn_id = f"fn-int-{uuid.uuid4()}"
    now = datetime.now(UTC)
    now_text = now.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def envelope(feedback_id: str, payload: dict) -> dict:
        return {
            "eventId": str(uuid.uuid4()),
            "eventType": "AlertFeedbackSubmitted",
            "eventSource": "secanod.integration-test",
            "timestamp": now_text,
            "specVersion": "1.0",
            "payload": {
                "feedbackId": feedback_id,
                "uc": UC,
                "operator": "integration-test",
                "dataClass": "public",
                **payload,
            },
        }

    rule_id = str(replay["ruleIds"][0])
    false_positive = envelope(
        fp_id,
        {
            "type": "false_positive",
            "alertId": alert_id,
            "reason": "integration-test synthetic false positive",
        },
    )
    false_negative = envelope(
        fn_id,
        {
            "type": "false_negative",
            "window": {
                "start": (now - timedelta(minutes=1)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "end": now_text,
            },
            "entity": {"ip": "198.18.0.1"},
            "expected": {"ruleId": rule_id},
            "evidenceRef": "integration-test synthetic false negative",
        },
    )
    with httpx.Client(timeout=5) as gateway_client:
        responses = [
            gateway_client.post(f"{GATEWAY_URL}/v1/feedback", json=item)
            for item in (false_positive, false_negative)
        ]
    assert all(response.status_code == 200 for response in responses), (
        "Gateway rejected or does not implement POST /v1/feedback for FP/FN feedback: HTTP "
        f"{[response.status_code for response in responses]}; the missing component feature is GW-2.4"
    )

    stored = client.get(f"{EVENT_STORE_URL}/v1/rules/{rule_id}/feedback", params={"uc": UC})
    assert stored.status_code == 200
    stored_ids = {item["feedbackId"] for item in stored.json()["items"]}
    assert {fp_id, fn_id} <= stored_ids
    forwarded = kafka_messages(FEEDBACK_TOPIC, timeout=5)
    forwarded_ids = {item.get("payload", {}).get("feedbackId") for item in forwarded}
    assert {fp_id, fn_id} <= forwarded_ids, (
        "feedback was stored but no AlertFeedbackSubmitted envelope reached secanod.int.feedback "
        "for the Engine; missing feature maps to GW-2.4 / LE-2.8"
    )


def test_external_llm_path_is_disabled_unless_anonymised() -> None:
    # The integration deployment must not enable an external endpoint. The components'
    # documented boundary is explicit opt-in plus public/anonymised data (secAnoD-06);
    # full anonymisation in XAI is XA-2.7.
    import subprocess

    def env_of(container: str) -> dict[str, str]:
        result = subprocess.run(
            ["docker", "inspect", container, "--format", "{{json .Config.Env}}"],
            check=True,
            capture_output=True,
            text=True,
        )
        values: dict[str, str] = {}
        for item in json_loads_list(result.stdout):
            key, _, value = item.partition("=")
            values[key] = value
        return values

    engine = env_of("secanod-int-llm-engine")
    xai = env_of("secanod-int-xai")
    assert engine.get("ALLOW_EXTERNAL_LLM", "false").lower() != "true"
    assert xai.get("XAI_ALLOW_EXTERNAL_LLM", "false").lower() != "true"
    assert xai.get("XAI_MODE", "template") == "template"


def json_loads_list(text: str) -> list[str]:
    value = json.loads(text)
    return value if isinstance(value, list) else []
