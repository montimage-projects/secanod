"""Measure relay latency and volume for the committed public/synthetic A4 replay fixture."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import re
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

DEFAULT_FIXTURE = Path("fixtures/stix/d1-a4/d1-a4-rule231-unauthorised-access.json")
INPUT_TOPIC = "secanod.int.rule-alerts"
OUTPUT_TOPIC = "UC5.SECANOD.alerts"

BUNDLE_ID_RE = re.compile(r"bundle--([0-9a-fA-F-]{36})")
TIMESTAMP_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z")


def load_fixture(path: Path) -> tuple[bytes, dict[str, str]]:
    """Return the fixture bytes unchanged plus the provenance metadata used in the report."""

    payload = path.read_bytes()
    try:
        bundle = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ValueError(f"fixture is not valid JSON: {exc}") from exc
    if bundle.get("type") != "bundle" or not str(bundle.get("id", "")).startswith("bundle--"):
        raise ValueError(f"fixture {path} is not a STIX bundle")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError(f"fixture {path} has no STIX object list")
    attack = next((item for item in objects if item.get("type") == "x-attack-type"), {})
    identity = next((item for item in objects if item.get("type") == "identity"), {})
    references = attack.get("external_references") or []
    attack_extension = attack.get("extensions", {}).get("x-attack-type-ext", {})
    probe_extension = identity.get("extensions", {}).get("x-probe-id-ext", {})
    return payload, {
        "bundle_id": str(bundle["id"]),
        "attack_name": str(attack.get("name", "")),
        "rule_id": str(references[0].get("external_id", "")) if references else "",
        "priority": str(attack_extension.get("priority", "")),
        "input_source": str(probe_extension.get("input-source", "")),
    }


def _alert_timestamp(bundle: dict[str, Any]) -> str | None:
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        return None
    observed = next(
        (item for item in objects if isinstance(item, dict) and item.get("type") == "observed-data"),
        None,
    )
    if observed is None:
        return None
    value = observed.get("first_observed") or observed.get("created")
    return value if isinstance(value, str) else None


def _shift_timestamp(timestamp: str, offset_ms: int) -> str | None:
    """Shift one UTC timestamp by whole milliseconds, preserving its exact string width."""

    match = TIMESTAMP_RE.fullmatch(timestamp)
    if match is None:
        return None
    base, fraction = match.groups()
    try:
        parsed = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
        shifted = parsed + timedelta(milliseconds=offset_ms)
    except (ValueError, OverflowError):
        return None
    result = shifted.strftime("%Y-%m-%dT%H:%M:%S")
    if fraction is not None:
        width = len(fraction)
        digits = f"{shifted.microsecond:06d}"
        digits = digits[:width] if width <= 6 else digits + "0" * (width - 6)
        result += f".{digits}"
    return result + "Z"


def sample_payloads(template: bytes, count: int) -> list[bytes]:
    """Return ``count`` deterministic, distinct, byte-size-preserving copies of the template.

    Each copy replaces every occurrence of the template bundle UUID (shared by the
    bundle and the ``x-mmt-session`` object in the fixture) with a deterministic
    per-sample UUID, and shifts the alert timestamp forward by the sample index in
    milliseconds. Both edits are fixed-width, so every copy keeps the exact template
    byte size while remaining a contract-valid STIX bundle; copies differ from each
    other, which makes duplicates and unexpected outputs observable end to end.
    """

    try:
        bundle = json.loads(template)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"template is not valid JSON: {exc}") from exc
    if not isinstance(bundle, dict):
        raise ValueError("template is not a STIX bundle")
    match = BUNDLE_ID_RE.fullmatch(str(bundle.get("id", "")))
    if match is None:
        raise ValueError("template bundle id does not carry a UUID")
    template_uuid = match.group(1)
    base_timestamp = _alert_timestamp(bundle)
    text = template.decode("utf-8")

    payloads: list[bytes] = []
    seen: set[bytes] = set()
    for index in range(count):
        sample_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"secanod-a4-replay:{template_uuid}:{index}"))
        sample_text = text.replace(template_uuid, sample_uuid)
        if base_timestamp is not None:
            shifted = _shift_timestamp(base_timestamp, index)
            if shifted is not None:
                sample_text = sample_text.replace(base_timestamp, shifted)
        sample = sample_text.encode("utf-8")
        if len(sample) != len(template):
            raise ValueError("per-sample copy does not preserve the template byte size")
        if sample in seen:
            raise ValueError("per-sample copies are not distinct")
        seen.add(sample)
        payloads.append(sample)
    return payloads


def percentile(values: list[float], percent: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(percent / 100 * len(ordered)) - 1)
    return ordered[index]


def _round_ms(value: float | None) -> float | None:
    return round(value * 1000, 3) if value is not None else None


def summarize_measurement(
    *,
    fixture: Path,
    metadata: dict[str, str],
    input_topic: str,
    output_topic: str,
    payload_size: int,
    requested: int,
    sent: int,
    distinct_inputs: int,
    latencies: list[float],
    received: int,
    matched: int,
    duplicates: int,
    unexpected: int,
    output_bytes: int,
    elapsed: float,
    timed_out: bool,
) -> dict[str, Any]:
    input_bytes = payload_size * sent
    return {
        "measurement": "secanod-api-gateway A4 replay relay",
        "input": {
            "fixture": fixture.as_posix(),
            "bundle_id": metadata.get("bundle_id", ""),
            "attack_name": metadata.get("attack_name", ""),
            "rule_id": metadata.get("rule_id", ""),
            "priority": metadata.get("priority", ""),
            "input_source": metadata.get("input_source", ""),
        },
        "topics": {"input": input_topic, "output": output_topic},
        "latency_ms": {
            "count": len(latencies),
            "min": _round_ms(min(latencies) if latencies else None),
            "mean": _round_ms(sum(latencies) / len(latencies) if latencies else None),
            "p50": _round_ms(percentile(latencies, 50)),
            "p95": _round_ms(percentile(latencies, 95)),
            "max": _round_ms(max(latencies) if latencies else None),
        },
        "volume": {
            "requested_messages": requested,
            "sent_messages": sent,
            "distinct_input_payloads": distinct_inputs,
            "received_messages": received,
            "matched_messages": matched,
            "lost_messages": sent - matched,
            "payload_bytes": payload_size,
            "input_bytes": input_bytes,
            "output_bytes": output_bytes,
            "elapsed_s": round(elapsed, 6),
            "received_messages_per_s": round(received / elapsed, 3) if elapsed > 0 else 0.0,
            "output_mib_per_s": round(output_bytes / elapsed / (1024 * 1024), 6) if elapsed > 0 else 0.0,
        },
        "integrity": {
            "byte_exact_outputs": matched,
            "duplicate_outputs": duplicates,
            "unexpected_outputs": unexpected,
            "timed_out": timed_out,
        },
    }


async def measure_replay(
    producer: Any,
    consumer: Any,
    payload: bytes,
    *,
    count: int,
    input_topic: str,
    output_topic: str,
    fixture: Path,
    metadata: dict[str, str],
    timeout_seconds: float,
    drain_seconds: float,
) -> dict[str, Any]:
    """Replay deterministic per-sample copies of the fixture and pair outputs by exact content.

    Each input is a distinct byte string, so an output can only be paired with the one
    input it copies byte for byte: a duplicated output is never counted as the receipt
    of a different missing input. Once every input has been matched, the consumer keeps
    draining for ``drain_seconds`` so that duplicate or unexpected outputs caused by
    at-least-once relaying are observed and reported instead of silently stopping.
    """

    if count < 1:
        raise ValueError("count must be at least 1")
    payloads = sample_payloads(payload, count)
    index_by_payload = {sample: index for index, sample in enumerate(payloads)}
    send_times: list[float] = []
    receive_times: list[float] = []
    output_sizes: list[int] = []
    matched: dict[int, float] = {}
    duplicates = 0
    unexpected = 0
    timed_out = False

    async def produce() -> None:
        for sample in payloads:
            await producer.send_and_wait(input_topic, sample)
            send_times.append(time.perf_counter())

    async def consume() -> None:
        nonlocal duplicates, unexpected, timed_out
        drain_deadline: float | None = None
        while True:
            now = time.perf_counter()
            if len(matched) >= count:
                if drain_deadline is None:
                    drain_deadline = now + drain_seconds
                wait = drain_deadline - now
                if wait <= 0:
                    return
            else:
                wait = timeout_seconds
            try:
                message = await asyncio.wait_for(consumer.getone(), timeout=wait)
            except TimeoutError:
                timed_out = len(matched) < count
                return
            received_at = time.perf_counter()
            receive_times.append(received_at)
            output_sizes.append(len(message.value))
            index = index_by_payload.get(message.value)
            if index is None:
                unexpected += 1
            elif index in matched:
                duplicates += 1
            else:
                matched[index] = received_at

    await consumer.start()
    await producer.start()
    try:
        await asyncio.gather(produce(), consume())
    finally:
        await producer.stop()
        await consumer.stop()
    latencies = [matched[index] - send_times[index] for index in sorted(matched)]
    elapsed = receive_times[-1] - send_times[0] if send_times and receive_times else 0.0
    return summarize_measurement(
        fixture=fixture,
        metadata=metadata,
        input_topic=input_topic,
        output_topic=output_topic,
        payload_size=len(payload),
        requested=count,
        sent=len(send_times),
        distinct_inputs=len(index_by_payload),
        latencies=latencies,
        received=len(receive_times),
        matched=len(matched),
        duplicates=duplicates,
        unexpected=unexpected,
        output_bytes=sum(output_sizes),
        elapsed=elapsed,
        timed_out=timed_out,
    )


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap", default="127.0.0.1:9092")
    parser.add_argument("--input-topic", default=INPUT_TOPIC)
    parser.add_argument("--output-topic", default=OUTPUT_TOPIC)
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--count", type=positive_int, default=300)
    parser.add_argument("--timeout-seconds", type=float, default=30.0)
    parser.add_argument("--drain-seconds", type=float, default=3.0)
    return parser


async def run(args: argparse.Namespace) -> tuple[dict[str, Any], bool]:
    payload, metadata = load_fixture(args.fixture)
    group_id = f"secanod-a4-measure-{uuid.uuid4()}"
    consumer = AIOKafkaConsumer(
        args.output_topic,
        bootstrap_servers=args.bootstrap,
        group_id=group_id,
        auto_offset_reset="earliest",
        enable_auto_commit=False,
    )
    producer = AIOKafkaProducer(bootstrap_servers=args.bootstrap, enable_idempotence=True)
    result = await measure_replay(
        producer,
        consumer,
        payload,
        count=args.count,
        input_topic=args.input_topic,
        output_topic=args.output_topic,
        fixture=args.fixture,
        metadata=metadata,
        timeout_seconds=args.timeout_seconds,
        drain_seconds=args.drain_seconds,
    )
    complete = (
        result["volume"]["lost_messages"] == 0
        and result["integrity"]["duplicate_outputs"] == 0
        and result["integrity"]["unexpected_outputs"] == 0
    )
    return result, complete


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    result, complete = asyncio.run(run(args))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
