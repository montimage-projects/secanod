"""Publish real mmt-probe session/event reports in the Engine input envelope."""

from __future__ import annotations

import argparse
import csv
import json
import os
import time
import uuid
from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Self

from confluent_kafka import Producer

# secanod-llm-engine 87115c1 README, "secanod.int.events producer contract":
# one envelope per native report; CSV lines remain strings in payload.report;
# id-1 startup reports are dropped; event ids are stable under redelivery; the
# envelope timestamp comes from report index 3.
EVENT_TYPE = "MmtReport"
SPEC_VERSION = "1.0"
MINIMUM_REPORT_FIELDS = {"100": 26, "1000": 6}

# Explicit librdkafka queue bounds. BufferError is backpressure: delivery
# callbacks are served with poll() and the same message is retried.
QUEUE_BUFFERING_MAX_MESSAGES = 10_000
QUEUE_BUFFERING_MAX_KBYTES = 32_768
CALLBACK_POLL_INTERVAL = 100
DELIVERY_ERROR_EXAMPLES = 10


class ReportTypeCount:
    def __init__(self) -> None:
        self.read = 0
        self.published = 0
        self.delivered = 0
        self.failed = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "read": self.read,
            "published": self.published,
            "delivered": self.delivered,
            "failed": self.failed,
        }


class PublishStats:
    def __init__(self) -> None:
        self.by_report_type: defaultdict[str, ReportTypeCount] = defaultdict(ReportTypeCount)
        self.dropped_unsupported_or_malformed = 0

    def total(self, name: str) -> int:
        return sum(getattr(count, name) for count in self.by_report_type.values())


class StreamingManifestWriter:
    def __init__(self, path: str | Path, initial_fields: dict[str, Any]) -> None:
        self.path = Path(path)
        self.temporary_path = self.path.with_name(self.path.name + ".tmp")
        self.initial_fields = initial_fields
        self.event_count = 0
        self._file = None
        self._first_event = True
        self._finished = False

    def __enter__(self) -> Self:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = self.temporary_path.open("w", encoding="utf-8")
        self._file.write("{\n")
        for key, value in self.initial_fields.items():
            self._write_field(key, value, comma=True)
        self._file.write('  "eventIds": [')
        return self

    def __exit__(self, _exc_type, _exc, _traceback) -> None:
        if self._file is not None and not self._file.closed:
            self._file.close()

    def _write_field(self, key: str, value: Any, comma: bool) -> None:
        assert self._file is not None
        suffix = "," if comma else ""
        self._file.write(f"  {json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}{suffix}\n")

    def add_event_id(self, event_id: str) -> None:
        assert self._file is not None
        self._file.write(",\n" if not self._first_event else "\n")
        self._file.write(f"    {json.dumps(event_id)}")
        self._first_event = False
        self.event_count += 1

    def finish(self, final_fields: dict[str, Any], destination: Path | None = None) -> None:
        if self._finished:
            return
        assert self._file is not None
        self._file.write("\n  ],\n")
        items = list(final_fields.items())
        for index, (key, value) in enumerate(items):
            self._write_field(key, value, comma=index < len(items) - 1)
        self._file.write("}\n")
        self._file.close()
        os.replace(self.temporary_path, destination or self.path)
        self._finished = True


def csv_fields(line: str) -> list[str] | None:
    try:
        return next(csv.reader([line], strict=True))
    except csv.Error:
        return None


def report_type_key(fields: list[str] | None) -> str:
    if not fields:
        return "unknown"
    try:
        return str(int(fields[0].strip()))
    except (TypeError, ValueError):
        return "unknown"


def valid_report_fields(fields: list[str] | None) -> list[str] | None:
    if fields is None:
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


def report_fields(line: str) -> list[str] | None:
    return valid_report_fields(csv_fields(line))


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


def native_report_lines(directory: str | Path) -> Iterator[tuple[str, int, str]]:
    root = Path(directory)
    for path in sorted(root.glob("*_data.csv")):
        if not path.is_file():
            continue
        with path.open("r", encoding="utf-8", newline="") as handle:
            for line_number, line in enumerate(handle, start=1):
                line = line.rstrip("\r\n")
                if line.strip():
                    yield path.name, line_number, line


def messages_from_reports(
    lines: Iterable[tuple[str, int, str]], replay_id: str | None = None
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


def delivery_callback(
    report_type: str, stats: PublishStats, delivery_errors: list[str]
):
    def delivered(error, _message) -> None:
        count = stats.by_report_type[report_type]
        if error is None:
            count.delivered += 1
            return
        count.failed += 1
        if len(delivery_errors) < DELIVERY_ERROR_EXAMPLES:
            delivery_errors.append(f"report type {report_type}: {error}")

    return delivered


def publish_report_stream(
    report_directory: str | Path,
    replay_id: str,
    bootstrap: str,
    topic: str,
    stats: PublishStats,
    delivery_errors: list[str],
    manifest_writer: StreamingManifestWriter,
    flush_timeout: float,
) -> None:
    producer = Producer(
        {
            "bootstrap.servers": bootstrap,
            "enable.idempotence": True,
            "queue.buffering.max.messages": QUEUE_BUFFERING_MAX_MESSAGES,
            "queue.buffering.max.kbytes": QUEUE_BUFFERING_MAX_KBYTES,
        }
    )
    since_callback_poll = 0
    for source_file, line_number, line in native_report_lines(report_directory):
        parsed = csv_fields(line)
        report_type = report_type_key(parsed)
        count = stats.by_report_type[report_type]
        count.read += 1
        fields = valid_report_fields(parsed)
        if fields is None:
            stats.dropped_unsupported_or_malformed += 1
            continue
        message = envelope(line, fields, source_file, line_number, replay_id)
        raw = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode()
        while True:
            try:
                producer.produce(
                    topic,
                    key=message["eventId"].encode(),
                    value=raw,
                    on_delivery=delivery_callback(report_type, stats, delivery_errors),
                )
                break
            except BufferError:
                producer.poll(0.1)
        count.published += 1
        manifest_writer.add_event_id(str(message["eventId"]))
        since_callback_poll += 1
        if since_callback_poll >= CALLBACK_POLL_INTERVAL:
            producer.poll(0)
            since_callback_poll = 0
    producer.poll(0)
    remaining = producer.flush(flush_timeout)
    failed = stats.total("failed")
    if remaining or failed:
        details = []
        if remaining:
            details.append(f"{remaining} Kafka messages were not delivered within {flush_timeout:g}s")
        if failed:
            details.append(f"{failed} Kafka deliveries failed")
            if delivery_errors:
                details.append("; ".join(delivery_errors))
        raise RuntimeError(": ".join(details))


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
    parser.add_argument("--flush-timeout", type=float, default=120.0)
    parser.add_argument("--hold", action="store_true", help="keep the container alive after publishing")
    args = parser.parse_args()

    # The health gate only checks that the manifest exists, and the volume
    # outlives the container: drop an earlier run's manifest before anything else.
    # A failed run leaves its diagnostics beside that path, never on it.
    failed_manifest = Path(f"{args.manifest}.failed")
    Path(args.manifest).unlink(missing_ok=True)
    failed_manifest.unlink(missing_ok=True)

    try:
        replay_id = Path(args.replay_id_file).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"probe replay id file is missing: {args.replay_id_file}") from exc
    if not replay_id:
        raise RuntimeError(f"probe replay id file is empty: {args.replay_id_file}")
    report_directory = Path(args.probe_reports) / replay_id
    stock_rows = stock_security_reports(args.stock_reports)
    stats = PublishStats()
    delivery_errors: list[str] = []
    failure: Exception | None = None
    succeeded = False
    initial_fields = {
        "inputMode": "probe-files",
        "replayId": replay_id,
        "reportDirectory": str(report_directory),
        "topic": args.topic,
    }

    with StreamingManifestWriter(args.manifest, initial_fields) as manifest_writer:
        try:
            publish_report_stream(
                report_directory,
                replay_id,
                args.bootstrap,
                args.topic,
                stats,
                delivery_errors,
                manifest_writer,
                args.flush_timeout,
            )
            if stats.total("published") == 0:
                raise RuntimeError(
                    f"no native mmt-probe session/event reports found in {report_directory}"
                )
            succeeded = True
        except Exception as exc:
            failure = exc
            raise
        finally:
            counts = {
                report_type: count.as_dict()
                for report_type, count in sorted(stats.by_report_type.items())
            }
            final_fields: dict[str, Any] = {
                "created": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "read": stats.total("read"),
                "produced": stats.total("published"),
                "published": stats.total("published"),
                "delivered": stats.total("delivered"),
                "failed": stats.total("failed"),
                "droppedUnsupportedOrMalformed": stats.dropped_unsupported_or_malformed,
                "reportTypeCounts": counts,
                "reportTypes": sorted(
                    int(report_type)
                    for report_type, count in stats.by_report_type.items()
                    if count.published and report_type.isdigit()
                ),
                "stockMmtSecurityReports": len(stock_rows),
                "stockMmtRuleIds": [str(row[4]) for row in stock_rows],
                "producerQueue": {
                    "queue.buffering.max.messages": QUEUE_BUFFERING_MAX_MESSAGES,
                    "queue.buffering.max.kbytes": QUEUE_BUFFERING_MAX_KBYTES,
                },
                "flushTimeoutSeconds": args.flush_timeout,
                "deliveryErrors": delivery_errors,
            }
            if failure is not None:
                final_fields["error"] = str(failure)
            manifest_writer.finish(final_fields, None if succeeded else failed_manifest)

    print(
        json.dumps(
            {
                "manifest": args.manifest,
                "produced": stats.total("published"),
                "delivered": stats.total("delivered"),
                "failed": stats.total("failed"),
                "droppedUnsupportedOrMalformed": stats.dropped_unsupported_or_malformed,
            },
            sort_keys=True,
        ),
        flush=True,
    )
    if args.hold:
        while True:
            time.sleep(3600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
