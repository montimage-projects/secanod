#!/usr/bin/env python3
"""Measure template-mode per-alert service time on a deterministic synthetic burst.

The harness uses only generated public TEST-NET addresses and an in-process
serializing publisher. It does not need Kafka, the Event Store, use-case data,
or external network access. Run it once per source revision while pointing
PYTHONPATH at that revision's ``src`` directory and ``--config`` at that
revision's config file.
"""

from __future__ import annotations

import argparse
import json
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from secanod_xai.config import load_config
from secanod_xai.evidence import InMemoryAlertIndex
from secanod_xai.models import Alert, AlertKind, TraceEvent
from secanod_xai.service import XaiService


class SerializingPublisher:
    """Apply the Kafka payload serialization cost without requiring a broker."""

    def __init__(self) -> None:
        self.payload_sizes: list[int] = []
        self._lock = threading.Lock()

    def publish(self, topic: str, message: dict[str, Any], key: str | None = None) -> None:
        del topic, key
        encoded = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        with self._lock:
            self.payload_sizes.append(len(encoded))


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((len(ordered) - 1) * fraction)))
    return ordered[index]


def make_alert(number: int, trace_events: int, correlated: bool) -> Alert:
    base = 1_700_000_000.0
    if correlated:
        source_ip = "192.0.2.10"
        destination_ip = "198.51.100.20"
    else:
        source_ip = f"192.0.2.{10 + number % 200}"
        destination_ip = f"198.51.100.{20 + number % 200}"
    timestamp = base + number * 0.1
    trace = tuple(
        TraceEvent(
            timestamp + offset * 0.01,
            "synthetic websocket connection rejection",
            {
                "ip.src": source_ip,
                "ip.dst": destination_ip,
                "tcp.dport": str(1000 + offset),
                "websocket.handshake.status": "rejected",
                "payload.bytes": str(offset * 17),
            },
        )
        for offset in range(trace_events)
    )
    return Alert(
        alert_id=f"synthetic-burst-alert-{number}",
        kind=AlertKind.RULE_ALERT,
        timestamp=timestamp,
        uc="UC5",
        priority="medium",
        source_ip=source_ip,
        destination_ip=destination_ip,
        rule_id="56",
        rule_description="synthetic repeated connection flood",
        verdict="malicious",
        rule_type="flood",
        trace=trace,
    )


def run_burst(
    config_path: str,
    alert_count: int,
    trace_events: int,
    correlated: bool,
    workers: int = 1,
) -> dict[str, Any]:
    service = XaiService(load_config(config_path), publisher=SerializingPublisher())
    assert isinstance(service.publisher, SerializingPublisher)
    index = InMemoryAlertIndex()
    alerts = [make_alert(number, trace_events, correlated) for number in range(alert_count)]

    def timed_process(alert: Alert) -> float:
        started = time.perf_counter()
        service.process_alert(alert, index)
        return time.perf_counter() - started

    if workers == 1:
        timings = [timed_process(alert) for alert in alerts]
    else:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="benchmark-worker") as executor:
            timings = list(executor.map(timed_process, alerts))
    return {
        "timings_ms": [value * 1000 for value in timings],
        "payload_sizes": service.publisher.payload_sizes,
        "failures": getattr(service, "failure_count", 0),
        "degraded_reports": getattr(service, "degraded_report_count", 0),
    }


def summarize(values: list[float]) -> dict[str, float]:
    return {
        "mean": statistics.mean(values) if values else 0.0,
        "p50": percentile(values, 0.50),
        "p95": percentile(values, 0.95),
        "max": max(values) if values else 0.0,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config/secanod-xai.yaml")
    parser.add_argument("--alerts", type=int, default=100)
    parser.add_argument("--trace-events", type=int, default=8)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--workers", type=int, default=1, help="parallel report-processing workers")
    parser.add_argument("--revision", default="current")
    shape = parser.add_mutually_exclusive_group()
    shape.add_argument("--correlated", action="store_true", default=True)
    shape.add_argument("--uncorrelated", action="store_false", dest="correlated")
    args = parser.parse_args()
    if args.alerts < 1 or args.trace_events < 0 or args.repeats < 1 or args.workers < 1:
        parser.error(
            "--alerts, --repeats and --workers must be positive; --trace-events must be non-negative"
        )

    runs = [
        run_burst(args.config, args.alerts, args.trace_events, args.correlated, args.workers)
        for _ in range(args.repeats)
    ]
    timings = [value for run in runs for value in run["timings_ms"]]
    sizes = [value for run in runs for value in run["payload_sizes"]]
    result = {
        "benchmark": "secanod-xai-template-service-time",
        "revision": args.revision,
        "input": {
            "kind": "deterministic synthetic rule-alert burst",
            "data_class": "public",
            "alerts_per_run": args.alerts,
            "trace_events_per_alert": args.trace_events,
            "correlated_entities": args.correlated,
            "repeats": args.repeats,
            "workers": args.workers,
        },
        "method": {
            "scope": "in-process template report build plus JSON serialization",
            "excluded": "Kafka broker/network latency, consumer queueing and Event Store HTTP latency",
            "timing": "time.perf_counter around XaiService.process_alert for each alert",
        },
        "per_alert_service_ms": summarize(timings),
        "report_bytes": summarize([float(value) for value in sizes]),
        "failures": sum(run["failures"] for run in runs),
        "degraded_reports": sum(run["degraded_reports"] for run in runs),
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
