"""Publish synthetic XAI reports for committed STIX fixtures in end-to-end tests."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aiokafka import AIOKafkaProducer

logger = logging.getLogger(__name__)


def synthetic_report(bundle: dict[str, Any], uc: str) -> dict[str, Any]:
    alert_id = bundle["id"]
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1 -- id
    report_id = f"report--{hashlib.sha1(alert_id.encode('utf-8'), usedforsecurity=False).hexdigest()}"
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1 -- id
    event_id = f"evt-{hashlib.sha1(report_id.encode('utf-8'), usedforsecurity=False).hexdigest()}"
    return {
        "eventId": event_id,
        "eventType": "XaiReportGenerated",
        "eventSource": "secanod.xai.fixture",
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "specVersion": "1.0",
        "payload": {
            "reportId": report_id,
            "alertRef": alert_id,
            "uc": uc,
            "mode": "template",
            "elements": {
                "what": "Synthetic end-to-end XAI report for a fixture alert.",
                "whyItMatters": "It proves that operators can open the report linked from the alert.",
                "signals": [{"name": "fixture-alert", "evidenceId": "ev-fixture"}],
                "relatedAlerts": [],
                "nextStep": {
                    "text": "No operator action; this report is synthetic test data.",
                    "playbookRef": None,
                    "reasonIfNone": "synthetic end-to-end fixture",
                },
            },
            "rootCause": {
                "event": None,
                "confidence": None,
                "method": "temporal",
                "label": "synthetic",
                "summary": "Synthetic fixture report; no root cause is asserted.",
            },
            "evidence": [{"id": "ev-fixture", "type": "alert", "ref": alert_id}],
            "model": {"name": "secanod-xai-template-fixture", "version": "synthetic"},
        },
    }


async def publish_reports(bootstrap: str, topic: str, fixtures: Path, uc: str) -> int:
    files = await asyncio.to_thread(lambda: sorted(fixtures.glob("*.json")))
    if not files:
        raise ValueError(f"no fixture JSON files in {fixtures}")
    producer = AIOKafkaProducer(bootstrap_servers=bootstrap, enable_idempotence=True)
    last_error: Exception | None = None
    for _ in range(30):
        try:
            await producer.start()
            break
        except Exception as exc:
            last_error = exc
            await asyncio.sleep(1)
    else:
        raise ConnectionError(f"cannot connect to Kafka at {bootstrap}: {last_error}")
    try:
        for path in files:
            bundle = json.loads(await asyncio.to_thread(path.read_text, encoding="utf-8"))
            report = synthetic_report(bundle, uc)
            raw = json.dumps(report, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            await producer.send_and_wait(topic, raw, key=report["payload"]["reportId"].encode("utf-8"))
            logger.info("published synthetic XAI report %s to %s", report["payload"]["reportId"], topic)
    finally:
        await producer.stop()
    return len(files)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bootstrap", default="127.0.0.1:9092")
    parser.add_argument("--topic", default="secanod.int.xai")
    parser.add_argument("--fixtures", default="fixtures/stix/d1")
    parser.add_argument("--uc", default="UC5")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    count = asyncio.run(publish_reports(args.bootstrap, args.topic, Path(args.fixtures), args.uc))
    print(f"published {count} synthetic XAI reports")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
