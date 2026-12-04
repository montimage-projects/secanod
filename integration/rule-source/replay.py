"""Replay the MMT OCPP output into the documented internal rule-alerts topic."""

from __future__ import annotations

import argparse
import json
import time
from datetime import UTC, datetime
from pathlib import Path

from confluent_kafka import Producer

from mmt_json_to_stix import security_report_to_stix, security_reports


def wait_for_security_reports(directory: Path, timeout_seconds: float) -> list[list]:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        rows = security_reports(directory)
        if rows:
            return rows
        time.sleep(0.5)
    raise TimeoutError(f"no mmt-security reports appeared in {directory}")


def publish(rows: list[list], bootstrap: str, topic: str) -> list[dict]:
    producer = Producer({"bootstrap.servers": bootstrap, "enable.idempotence": True})
    errors: list[str] = []
    bundles = []
    for row in rows:
        bundle = security_report_to_stix(row)
        bundles.append(bundle)
        raw = json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode()

        def delivery(error, _message):
            if error is not None:
                errors.append(str(error))

        producer.produce(topic, key=bundle["id"].encode(), value=raw, on_delivery=delivery)
    producer.flush(15)
    if errors:
        raise RuntimeError("Kafka delivery failed: " + "; ".join(errors))
    return bundles


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", default="/work/ocpp")
    parser.add_argument("--stock-reports", default="/work/stock")
    parser.add_argument("--manifest", default="/work/rule-alerts-manifest.json")
    parser.add_argument("--bootstrap", default="broker:9092")
    parser.add_argument("--topic", default="secanod.int.rule-alerts")
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--hold", action="store_true", help="keep the container alive after publishing")
    args = parser.parse_args()

    rows = wait_for_security_reports(Path(args.reports), args.timeout)
    bundles = publish(rows, args.bootstrap, args.topic)
    attack_objects = [
        next(obj for obj in bundle["objects"] if obj.get("type") == "x-attack-type") for bundle in bundles
    ]
    manifest = {
        "created": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "topic": args.topic,
        "produced": len(bundles),
        "alertIds": [bundle["id"] for bundle in bundles],
        "ruleIds": [
            str(attack["external_references"][0]["external_id"])
            for attack in attack_objects
        ],
        "mmtSecurityReports": len(rows),
        "stockMmtSecurityReports": len(security_reports(args.stock_reports)),
    }
    Path(args.manifest).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, sort_keys=True), flush=True)
    if args.hold:
        while True:
            time.sleep(3600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
