"""Publish deterministic synthetic MMT event/session reports for the Engine input."""

from __future__ import annotations

import argparse
import json
import random
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from confluent_kafka import Producer

from mmt_reports import rule_ids, security_reports

# Contract citations in secanod-llm-engine at the component commit used by this harness:
# - integration-plan.md:9 names `secanod.int.events` as MMT event/session reports in JSON envelopes;
#   integration-plan.md:15 defines the envelope fields used below.
# - src/secanod_llm_engine/ingest/mmt.py:3-6 accepts mmt-probe `output.format = JSON`
#   session reports (id 100) and event reports (id 1000), enveloped as `payload.report`.
# - docs/mmt-report-inventory.md:11-12 and ingest/mmt.py:106-143 document both report
#   kinds as `network_flow` inputs; models.py:10-17 defines that signal type.
# The contract does not assign a more specific input eventType; the generic envelope
# schema requires only a non-empty string, so `MmtReport` is used factually here.
SOURCE = "secanod.integration.synthetic-events"
BASE_EPOCH = 1_700_000_000.0


def session_report(index: int, rng: random.Random) -> list[Any]:
    """Return a synthetic report-id-100 array with the fields the Engine documents."""

    timestamp = BASE_EPOCH + index * 2.0
    packets = rng.randint(30, 90)
    octets = packets * rng.randint(45, 90)
    client_port = 40_000 + index
    server_port = 8080
    row: list[Any] = [
        100,
        3,
        SOURCE,
        timestamp,
        1,
        0,
        "99.178.354.0",
        "99.178.354.0",
        packets,
        octets,
        packets // 2,
        octets // 2,
        packets - packets // 2,
        octets - octets // 2,
        0,
        0,
        0,
        1,
        timestamp,
        "198.18.0.10",
        "192.0.2.20",
        "02:00:00:00:00:10",
        "02:00:00:00:00:20",
        1,
        server_port,
        client_port,
    ]
    row.extend([0] * (41 - len(row)))
    return row


def event_report(index: int) -> list[Any]:
    """Return a synthetic report-id-1000 `ip-event` array in the documented shape."""

    timestamp = BASE_EPOCH + index * 2.0 + 0.5
    entity = "198.18.0.10"
    return [1000, 3, SOURCE, timestamp, "ip-event", entity, 0, entity, "99.178.354.0"]


def envelope(report: list[Any]) -> dict[str, Any]:
    canonical = json.dumps(report, separators=(",", ":"), sort_keys=False)
    timestamp = datetime.fromtimestamp(float(report[3]), UTC).isoformat(timespec="milliseconds")
    return {
        "eventId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"secanod.int.events:{canonical}")),
        "eventType": "MmtReport",
        "eventSource": SOURCE,
        "timestamp": timestamp.replace("+00:00", "Z"),
        "specVersion": "1.0",
        "payload": {"report": report},
    }


def publish(messages: list[dict[str, Any]], bootstrap: str, topic: str) -> None:
    producer = Producer({"bootstrap.servers": bootstrap, "enable.idempotence": True})
    errors: list[str] = []
    for message in messages:
        raw = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode()

        def delivery(error, _message):
            if error is not None:
                errors.append(str(error))

        producer.produce(topic, key=message["eventId"].encode(), value=raw, on_delivery=delivery)
    producer.flush(15)
    if errors:
        raise RuntimeError("Kafka delivery failed: " + "; ".join(errors))


def synthetic_messages() -> list[dict[str, Any]]:
    rng = random.Random(230)
    reports: list[list[Any]] = []
    for index in range(3):
        reports.append(event_report(index))
        reports.append(session_report(index, rng))
    return [envelope(report) for report in reports]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stock-reports", default="/work/stock")
    parser.add_argument("--manifest", default="/work/synthetic-events-manifest.json")
    parser.add_argument("--bootstrap", default="broker:9092")
    parser.add_argument("--topic", default="secanod.int.events")
    parser.add_argument("--hold", action="store_true", help="keep the container alive after publishing")
    args = parser.parse_args()

    messages = synthetic_messages()
    publish(messages, args.bootstrap, args.topic)
    stock_rows = security_reports(args.stock_reports)
    manifest = {
        "created": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "topic": args.topic,
        "produced": len(messages),
        "eventIds": [message["eventId"] for message in messages],
        "reportTypes": [int(message["payload"]["report"][0]) for message in messages],
        "signalTypes": ["network_flow"],
        "stockMmtSecurityReports": len(stock_rows),
        "stockMmtRuleIds": rule_ids(stock_rows),
    }
    Path(args.manifest).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, sort_keys=True), flush=True)
    if args.hold:
        while True:
            time.sleep(3600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
