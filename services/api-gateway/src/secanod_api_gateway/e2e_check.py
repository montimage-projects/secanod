"""End-to-end POC verification used inside the Compose network."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

import httpx
from aiokafka import AIOKafkaConsumer

from secanod_api_gateway.stix import attack_object, priority_of, rule_id_of

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://gateway:8000")
SECAISOAR_URL = os.environ.get("SECAISOAR_STUB_URL", "http://secaisoar-stub:8000")
FEEDBACK_TOPIC = os.environ.get("FEEDBACK_TOPIC", "secanod.int.feedback")
BROKER = os.environ.get("BROKER", "broker:9092")
HEALTH_TOPIC = os.environ.get("HEALTH_TOPIC", "UC5.SECANOD.health")
OPERATOR_KEY = os.environ.get("FEEDBACK_OPERATOR_KEY", "")
ADMIN_KEY = os.environ.get("FEEDBACK_ADMIN_KEY", "")
FIXTURE_DIR = Path(os.environ.get("FIXTURE_DIR", "/app/fixtures/stix/d1"))


def load_fixtures() -> dict[str, tuple[dict[str, Any], str]]:
    fixtures = {}
    for path in sorted(FIXTURE_DIR.glob("*.json")):
        bundle = json.loads(path.read_text(encoding="utf-8"))
        raw = json.dumps(bundle, separators=(",", ":"), ensure_ascii=False)
        fixtures[bundle["id"]] = (bundle, raw)
    if not fixtures:
        raise RuntimeError(f"no fixtures in {FIXTURE_DIR}")
    return fixtures


async def wait_for_json(url: str, predicate, timeout_seconds: float = 45.0) -> Any:
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    last_error: Exception | None = None
    async with httpx.AsyncClient(timeout=2.0) as client:
        while asyncio.get_running_loop().time() < deadline:
            try:
                response = await client.get(url)
                if response.status_code == 200:
                    data = response.json()
                    if predicate(data):
                        return data
            except Exception as exc:
                last_error = exc
            await asyncio.sleep(0.5)
    detail = f": {last_error}" if last_error else ""
    raise TimeoutError(f"timed out waiting for {url}{detail}")


async def read_feedback_messages(expected_ids: set[str]) -> dict[str, dict[str, Any]]:
    consumer = AIOKafkaConsumer(
        FEEDBACK_TOPIC,
        bootstrap_servers=BROKER,
        group_id=f"secanod-api-gateway-e2e-engine-{uuid.uuid4()}",
        auto_offset_reset="earliest",
        enable_auto_commit=False,
    )
    await consumer.start()
    received: dict[str, dict[str, Any]] = {}
    try:
        deadline = asyncio.get_running_loop().time() + 20
        while set(received) != expected_ids and asyncio.get_running_loop().time() < deadline:
            try:
                message = await asyncio.wait_for(
                    consumer.getone(), timeout=max(1, deadline - asyncio.get_running_loop().time())
                )
            except TimeoutError:
                break
            envelope = json.loads(message.value.decode("utf-8"))
            feedback_id = envelope.get("payload", {}).get("feedbackId")
            if feedback_id in expected_ids:
                received[feedback_id] = envelope
    finally:
        await consumer.stop()
    if set(received) != expected_ids:
        raise TimeoutError(
            f"timed out waiting for feedback ids {sorted(expected_ids)}; got {sorted(received)}"
        )
    return received


async def read_health_message() -> dict[str, Any]:
    consumer = AIOKafkaConsumer(
        HEALTH_TOPIC,
        bootstrap_servers=BROKER,
        group_id=f"secanod-api-gateway-e2e-health-{uuid.uuid4()}",
        auto_offset_reset="earliest",
        enable_auto_commit=False,
    )
    await consumer.start()
    try:
        message = await asyncio.wait_for(consumer.getone(), timeout=20)
        return json.loads(message.value.decode("utf-8"))
    finally:
        await consumer.stop()


async def main() -> int:
    fixtures = load_fixtures()
    expected_ids = set(fixtures)

    await wait_for_json(f"{GATEWAY_URL}/v1/health", lambda data: data.get("status") == "up")
    consumed = await wait_for_json(
        f"{SECAISOAR_URL}/alerts",
        lambda data: len(data.get("items", [])) == len(fixtures),
    )
    records = consumed["items"]
    consumed_ids = {item["_source"]["data"]["stix_bundle_id"] for item in records}
    assert consumed_ids == expected_ids, (consumed_ids, expected_ids)

    for item in records:
        source = item["_source"]
        bundle_id = source["data"]["stix_bundle_id"]
        bundle, raw = fixtures[bundle_id]
        attack = attack_object(bundle) or {}
        assert source["data"]["priority"] == priority_of(bundle)
        assert source["rule"]["id"] == rule_id_of(attack)
        assert item["_raw"] == raw

    async with httpx.AsyncClient(timeout=2.0) as client:
        listed = (await client.get(f"{GATEWAY_URL}/v1/alerts")).json()["items"]
        assert {item["stixId"] for item in listed} == expected_ids
        for bundle_id in sorted(expected_ids):
            response = await client.get(f"{GATEWAY_URL}/v1/alerts/{bundle_id}")
            assert response.status_code == 200
            assert response.json()["bundle"]["id"] == bundle_id
        for bundle_id in sorted(expected_ids):
            linked = await wait_for_json(
                f"{GATEWAY_URL}/v1/alerts/{bundle_id}",
                lambda data: bool(data.get("xai_report_url")),
            )
            assert linked["xai_report_ref"].startswith("report--")
            report_response = await client.get(f"{GATEWAY_URL}{linked['xai_report_url']}")
            assert report_response.status_code == 200
            report = report_response.json()
            assert report["eventType"] == "XaiReportGenerated"
            assert report["payload"]["reportId"] == linked["xai_report_ref"]
            assert report["payload"]["alertRef"] == bundle_id
        stats = (await client.get(f"{GATEWAY_URL}/v1/stats")).json()
        assert stats["total"] == len(fixtures)
        config = (await client.get(f"{GATEWAY_URL}/v1/config")).json()
        assert config["uc"] == "UC5"
        assert config["api"]["read_only"] is True
        anonymous_write = await client.post(f"{GATEWAY_URL}/v1/feedback", json={})
        assert anonymous_write.status_code == 401
        authorized_write = await client.post(
            f"{GATEWAY_URL}/v1/alerts", json={}, headers={"X-API-Key": ADMIN_KEY}
        )
        assert authorized_write.status_code == 405

        fp_alert = listed[0]
        rule_id = fp_alert["ruleId"]
        fp_body = {
            "feedbackId": "fb-e2e-fp",
            "type": "false_positive",
            "alertId": fp_alert["stixId"],
            "reason": "synthetic e2e false positive",
            "operator": "e2e-test",
        }
        fp_response = await client.post(
            f"{GATEWAY_URL}/v1/feedback", json=fp_body, headers={"X-API-Key": OPERATOR_KEY}
        )
        assert fp_response.status_code == 200, fp_response.text
        assert fp_response.json() == {"feedbackId": "fb-e2e-fp", "written": 1, "duplicate": False}

        fn_body = {
            "feedbackId": "fb-e2e-fn",
            "type": "false_negative",
            "window": {"start": "2023-05-09T00:00:00Z", "end": "2023-05-09T00:05:00Z"},
            "entity": {"ip": fp_alert["src"] or "192.0.2.10"},
            "expected": {"ruleId": rule_id},
            "evidenceRef": "evidence://synthetic/e2e-fn",
            "operator": "e2e-test",
        }
        fn_response = await client.post(
            f"{GATEWAY_URL}/v1/feedback", json=fn_body, headers={"X-API-Key": OPERATOR_KEY}
        )
        assert fn_response.status_code == 200, fn_response.text
        assert fn_response.json() == {"feedbackId": "fb-e2e-fn", "written": 1, "duplicate": False}

        summary_response = await client.get(
            f"{GATEWAY_URL}/v1/rules/{rule_id}/feedback", params={"uc": "UC5"}
        )
        assert summary_response.status_code == 200, summary_response.text
        summary = summary_response.json()
        assert summary["counts"] == {"falsePositive": 1, "falseNegative": 1, "total": 2}
        assert {item["feedbackId"] for item in summary["items"]} == {"fb-e2e-fp", "fb-e2e-fn"}

    feedback = await read_feedback_messages({"fb-e2e-fp", "fb-e2e-fn"})
    for feedback_id, body in (("fb-e2e-fp", fp_body), ("fb-e2e-fn", fn_body)):
        envelope = feedback[feedback_id]
        assert envelope["eventType"] == "AlertFeedbackSubmitted"
        assert envelope["eventSource"] == "secanod.gateway"
        assert envelope["specVersion"] == "1.0"
        for key, value in body.items():
            assert envelope["payload"][key] == value
        assert envelope["payload"]["uc"] == "UC5"

    health = await read_health_message()
    assert health["eventType"] == "ApiGatewayHealth"
    assert health["payload"]["enabledSources"] == ["rule-alerts"]
    assert health["payload"]["uc"] == "UC5"
    assert health["payload"]["ruleSetId"] == "mmt-security-default"

    print(
        f"E2E PASS: {len(fixtures)} fixture alerts relayed unchanged; "
        "alerts and linked XAI reports readable; FP/FN feedback stored and published"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except Exception as exc:
        print(f"E2E FAIL: {exc}", file=sys.stderr)
        raise
