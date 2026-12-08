"""Publish real mmt-probe session/event reports in the Engine input envelope."""

from __future__ import annotations

import argparse
import csv
import json
import time
import uuid
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from pathlib import Path
from typing import Any

from confluent_kafka import Producer

# secanod-llm-engine 87115c1 README, "secanod.int.events producer contract":
# one envelope per native report; CSV lines remain strings in payload.report;
# id-1 startup reports are dropped; event ids are stable under redelivery; the
# envelope timestamp comes from report index 3.
EVENT_TYPE = "MmtReport"
SPEC_VERSION = "1.0"
MINIMUM_REPORT_FIELDS = {"100": 26, "1000": 6}


def report_fields(line: str) -> list[str] | None:
    try:
        fields = next(csv.reader([line], strict=True))
    except csv.Error:
        return None
    minimum_fields = MINIMUM_REPORT_FIELDS.get(fields[0]) if fields else None
    if len(fields) > 4 and fields[0] == "1000" and fields[4] == "ip-event":
        minimum_fields = 9
    if len(fields) < 4 or minimum_fields is None or len(fields) < minimum_fields:
        return None
    try:
        timestamp = Decimal(fields[3])
    except (InvalidOperation, ValueError):
        return None
    if not timestamp.is_finite():
        return None
    return fields


def utc_timestamp(epoch_text: str) -> str:
    value = Decimal(epoch_text)
    seconds = int(value)
    fraction = value - seconds
    microsecond = int((fraction * 1_000_000).to_integral_value(rounding=ROUND_HALF_EVEN))
    if microsecond == 1_000_000:
        seconds += 1
        microsecond = 0
    return (
        datetime.fromtimestamp(seconds, UTC)
        .replace(microsecond=microsecond)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def envelope(
    line: str,
    fields: list[str],
    source_file: str,
    line_number: int,
    replay_id: str | None = None,
) -> dict[str, Any]:
    probe_id = fields[1].strip()
    report_reference = json.dumps([replay_id, source_file, line_number, line], separators=(",", ":"))
    return {
        "eventId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"mmt-probe-report:{report_reference}")),
        "eventType": EVENT_TYPE,
        "eventSource": f"mmt-probe-{probe_id}" if probe_id else "mmt-probe",
        "timestamp": utc_timestamp(fields[3]),
        "specVersion": SPEC_VERSION,
        "payload": {"report": line},
    }


def native_report_lines(directory: str | Path) -> list[tuple[str, int, str]]:
    lines: list[tuple[str, int, str]] = []
    root = Path(directory)
    for path in sorted(root.glob("*_data.csv")):
        if not path.is_file():
            continue
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.strip():
                lines.append((path.name, line_number, line))
    return lines


def messages_from_reports(
    lines: list[tuple[str, int, str]], replay_id: str | None = None
) -> tuple[list[dict[str, Any]], int]:
    messages: list[dict[str, Any]] = []
    dropped = 0
    for source_file, line_number, line in lines:
        fields = report_fields(line)
        if fields is None:
            dropped += 1
            continue
        messages.append(envelope(line, fields, source_file, line_number, replay_id))
    return messages, dropped


def publish(messages: list[dict[str, Any]], bootstrap: str, topic: str) -> None:
    producer = Producer({"bootstrap.servers": bootstrap, "enable.idempotence": True})
    errors: list[str] = []
    for message in messages:
        raw = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode()

        def delivery(error, _message):
            if error is not None:
                errors.append(str(error))

        producer.produce(topic, key=message["eventId"].encode(), value=raw, on_delivery=delivery)
    remaining = producer.flush(15)
    if errors:
        raise RuntimeError("Kafka delivery failed: " + "; ".join(errors))
    if remaining:
        raise RuntimeError(f"{remaining} Kafka messages were not delivered within 15s")


def stock_security_reports(directory: str | Path) -> list[list[Any]]:
    rows: list[list[Any]] = []
    root = Path(directory)
    for path in sorted(item for item in root.glob("*") if item.is_file()):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        for line in lines:
            text = line.strip()
            if not text.startswith("["):
                continue
            try:
                row = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(row, list) and len(row) >= 9 and row[0] == 10:
                rows.append(row)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--probe-reports", default="/work/probe")
    parser.add_argument("--replay-id-file", default="/work/probe-events-replay-id")
    parser.add_argument("--stock-reports", default="/work/stock")
    parser.add_argument("--manifest", default="/work/probe-events-manifest.json")
    parser.add_argument("--bootstrap", default="broker:9092")
    parser.add_argument("--topic", default="secanod.int.events")
    parser.add_argument("--hold", action="store_true", help="keep the container alive after publishing")
    args = parser.parse_args()

    try:
        replay_id = Path(args.replay_id_file).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"probe replay id file is missing: {args.replay_id_file}") from exc
    if not replay_id:
        raise RuntimeError(f"probe replay id file is empty: {args.replay_id_file}")
    report_directory = Path(args.probe_reports) / replay_id
    lines = native_report_lines(report_directory)
    messages, dropped = messages_from_reports(lines, replay_id=replay_id)
    if not messages:
        raise RuntimeError(f"no native mmt-probe session/event reports found in {report_directory}")
    publish(messages, args.bootstrap, args.topic)
    stock_rows = stock_security_reports(args.stock_reports)
    manifest = {
        "created": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "inputMode": "probe-files",
        "replayId": replay_id,
        "reportDirectory": str(report_directory),
        "topic": args.topic,
        "produced": len(messages),
        "droppedUnsupportedOrMalformed": dropped,
        "eventIds": [message["eventId"] for message in messages],
        "reportTypes": sorted({int(message["payload"]["report"].split(",", 1)[0]) for message in messages}),
        "stockMmtSecurityReports": len(stock_rows),
        "stockMmtRuleIds": [str(row[4]) for row in stock_rows],
    }
    Path(args.manifest).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, sort_keys=True), flush=True)
    if args.hold:
        while True:
            time.sleep(3600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
