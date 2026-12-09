"""Golden-set benchmark for the POC path."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secanod_llm_engine.config import EngineConfig
from secanod_llm_engine.contracts import validate_message
from secanod_llm_engine.detection.llm import ReasoningClient
from secanod_llm_engine.detection.t1 import T1IsolationForestDetector
from secanod_llm_engine.ingest.flows import load_ocpp_app_csv
from secanod_llm_engine.pipeline import run_pipeline


@dataclass(frozen=True)
class Counts:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    def as_dict(self) -> dict[str, Any]:
        precision = self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0
        recall = self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }


def binary_counts(actual: dict[str, bool], predicted: set[str]) -> Counts:
    values = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    for key, positive in actual.items():
        guess = key in predicted
        if positive and guess:
            values["tp"] += 1
        elif positive:
            values["fn"] += 1
        elif guess:
            values["fp"] += 1
        else:
            values["tn"] += 1
    return Counts(**values)


def rule230_window_predictions(events: list[Any], window_keys: dict[str, str]) -> set[str]:
    """Fixture approximation of public rule 230 on aggregated OCPPFlowMeter rows.

    Rule 230's documented default is more than 10 Heartbeat CALLs in 10 s. The
    golden CSVs aggregate whole flows, so this comparison uses the same count
    field and documents the approximation in the report.
    """
    positive: set[str] = set()
    for event in events:
        if event.signal_type != "application_behavior" or event.event_id not in window_keys:
            continue
        if float(event.attributes.get("flow_total_ocpp16_heartbeat_packets", 0.0)) > 10.0:
            positive.add(window_keys[event.event_id])
    return positive


def boundary_fingerprint_input(config: EngineConfig) -> dict[str, Any]:
    """Canonical form of the boundary-relevant effective configuration.

    Ordering is canonicalised because the order of the configured signal
    detectors, protocols and threat classes does not change the boundary.
    """
    return {
        "window_seconds": config.window_seconds,
        "window_step_seconds": config.window_step_seconds,
        "min_independent_indicators": config.min_independent_indicators,
        "signal_detectors": [list(pair) for pair in sorted(config.signal_detectors)],
        "scope_protocols": sorted(config.scope_protocols),
        "scope_threat_classes": sorted(config.scope_threat_classes),
    }


def benchmark_fingerprint(
    train_csv: str | Path, test_csv: str | Path, config: EngineConfig, reasoning_name: str
) -> str:
    """Stable fingerprint of one benchmark run configuration.

    Runs differing only in the effective window/correlation, signal or scope
    boundary must not overwrite each other's report directory, so the boundary
    is part of the canonical input. The exact default effective configuration
    keeps the legacy input shape so that the documented default run id
    (``run-503393f3b7865391`` in README.md and ``reports/poc-benchmark/``) is
    preserved.
    """
    payload: dict[str, Any] = {
        "train": str(train_csv),
        "test": str(test_csv),
        "uc": config.uc,
        "detector": "isolation_forest",
        "reasoning": reasoning_name,
    }
    boundary = boundary_fingerprint_input(config)
    if boundary != boundary_fingerprint_input(EngineConfig()):
        payload["boundary"] = boundary
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]


def run_benchmark(
    train_csv: str | Path,
    test_csv: str | Path,
    config: EngineConfig,
    reasoning: ReasoningClient,
) -> dict[str, Any]:
    train_events = load_ocpp_app_csv(train_csv, uc=config.uc)
    test_events = load_ocpp_app_csv(test_csv, uc=config.uc)
    detector = T1IsolationForestDetector.train(
        train_events, list(config.detector_signals("isolation_forest"))
    )
    # A benchmark report has no partial-result semantics: continuing after a
    # T2 error would understate recall/F1 while looking complete. Fail fast so
    # a transient endpoint failure can never silently corrupt the metrics.
    result = run_pipeline(test_events, config, detector, reasoning, fail_fast=True)
    for message in result.detections:
        validate_message(message, "o5-anomaly-classified.schema.json")

    window_keys: dict[str, str] = {}
    actual: dict[str, bool] = {}
    labels: dict[str, set[str]] = {}
    for window in result.windows:
        positive = False
        for event in window.events:
            window_keys[event.event_id] = window.key
            if event.label:
                labels.setdefault(window.key, set()).add(event.label)
            positive = positive or (event.label not in {None, "normal"})
        actual[window.key] = positive

    t1_counts = binary_counts(actual, result.t1_union_window_keys)
    gated_counts = binary_counts(actual, result.gated_window_keys)
    emitted_counts = binary_counts(actual, result.emitted_window_keys)
    rule_counts = binary_counts(actual, rule230_window_predictions(test_events, window_keys))
    per_label: dict[str, dict[str, int]] = {}
    for key, values in labels.items():
        label = sorted(values)[0]
        row = per_label.setdefault(label, {"windows": 0, "detected": 0})
        row["windows"] += 1
        row["detected"] += int(key in result.emitted_window_keys)
    latency = result.llm_latencies_ms
    latency_report = {
        "calls": len(latency),
        "mean_ms": sum(latency) / len(latency) if latency else 0.0,
        "max_ms": max(latency) if latency else 0.0,
    }
    fingerprint = benchmark_fingerprint(train_csv, test_csv, config, reasoning.name)
    return {
        "run_id": f"run-{fingerprint}",
        "dataset": "secanod-ocpp-golden-v0",
        "uc": config.uc,
        "windows": len(result.windows),
        "detections": len(result.detections),
        "t1_union": t1_counts.as_dict(),
        "correlated_gate": gated_counts.as_dict(),
        "emitted_detections": emitted_counts.as_dict(),
        "rule230_fixture_baseline": {
            **rule_counts.as_dict(),
            "note": "approximation on aggregated OCPPFlowMeter rows, not a PCAP replay",
        },
        "false_positive_reduction": {
            "t1_union_fp": t1_counts.fp,
            "correlated_gate_fp": gated_counts.fp,
        },
        "per_label_windows": per_label,
        "t2_latency": latency_report,
        "schema_validated": True,
    }


def write_benchmark_report(report: dict[str, Any], output_dir: str | Path) -> Path:
    directory = Path(output_dir) / report["run_id"]
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "benchmark.json"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    lines = [
        f"# POC benchmark {report['run_id']}",
        "",
        (
            f"Dataset: `{report['dataset']}` · UC: `{report['uc']}` · "
            f"windows: {report['windows']} · detections: {report['detections']}"
        ),
        "",
        "| scorer | precision | recall | f1 | tp | fp | tn | fn |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name in (
        "rule230_fixture_baseline",
        "t1_union",
        "correlated_gate",
        "emitted_detections",
    ):
        row = report[name]
        lines.append(
            f"| {name} | {row['precision']:.4f} | {row['recall']:.4f} | "
            f"{row['f1']:.4f} | {row['tp']} | {row['fp']} | {row['tn']} | {row['fn']} |"
        )
    lines += [
        "",
        (
            f"FP reduction vs T1 alone: {report['false_positive_reduction']['t1_union_fp']} → "
            f"{report['false_positive_reduction']['correlated_gate_fp']} flagged benign windows."
        ),
        (
            f"T2 calls: {report['t2_latency']['calls']}; mean latency "
            f"{report['t2_latency']['mean_ms']:.2f} ms; max "
            f"{report['t2_latency']['max_ms']:.2f} ms."
        ),
        "",
        (
            "Note: the rule-230 row is the documented fixture approximation because "
            "the multi-GB attack PCAPs are not vendored."
        ),
    ]
    (directory / "benchmark.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return directory
