"""Publish committed STIX fixtures and record independent MMT replay evidence."""

from __future__ import annotations

import argparse
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from confluent_kafka import Producer

from mmt_reports import rule_ids, security_reports


def wait_for_security_reports(directory: Path, timeout_seconds: float) -> list[list[Any]]:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        rows = security_reports(directory)
        if rows:
            return rows
        time.sleep(0.5)
    raise TimeoutError(f"no mmt-security reports appeared in {directory}")


def fixture_bundles(directory: Path) -> list[dict[str, Any]]:
    """Load committed STIX contract fixtures without changing their content model."""

    bundles: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")):
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or value.get("type") != "bundle" or not isinstance(value.get("id"), str):
            raise ValueError(f"{path} is not a STIX bundle fixture")
        bundles.append(value)
    if not bundles:
        raise ValueError(f"no STIX fixture bundles in {directory}")
    return bundles


def fixture_rule_id(bundle: dict[str, Any]) -> str:
    for obj in bundle.get("objects", []):
        if not isinstance(obj, dict) or obj.get("type") != "x-attack-type":
            continue
        for ref in obj.get("external_references", []):
            if isinstance(ref, dict) and ref.get("source_name") == "mmt-security" and ref.get("external_id") is not None:
                return str(ref["external_id"])
    raise ValueError(f"fixture {bundle['id']} has no mmt-security rule id")


def publish(bundles: list[dict[str, Any]], bootstrap: str, topic: str) -> None:
    producer = Producer({"bootstrap.servers": bootstrap, "enable.idempotence": True})
    errors: list[str] = []
    for bundle in bundles:
        raw = json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode()

        def delivery(error, _message):
            if error is not None:
                errors.append(str(error))

        producer.produce(topic, key=bundle["id"].encode(), value=raw, on_delivery=delivery)
    producer.flush(15)
    if errors:
        raise RuntimeError("Kafka delivery failed: " + "; ".join(errors))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", default="/work/ocpp")
    parser.add_argument("--stock-reports", default="/work/stock")
    parser.add_argument("--fixtures", default="/fixtures")
    parser.add_argument("--manifest", default="/work/rule-alerts-manifest.json")
    parser.add_argument("--bootstrap", default="broker:9092")
    parser.add_argument("--topic", default="secanod.int.rule-alerts")
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--hold", action="store_true", help="keep the container alive after publishing")
    args = parser.parse_args()

    rows = wait_for_security_reports(Path(args.reports), args.timeout)
    stock_rows = security_reports(args.stock_reports)
    bundles = fixture_bundles(Path(args.fixtures))
    publish(bundles, args.bootstrap, args.topic)
    manifest = {
        "created": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "topic": args.topic,
        "produced": len(bundles),
        "fixtureAlerts": len(bundles),
        "alertIds": [bundle["id"] for bundle in bundles],
        "ruleIds": [fixture_rule_id(bundle) for bundle in bundles],
        "mmtSecurityReports": len(rows),
        "mmtRuleIds": rule_ids(rows),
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
