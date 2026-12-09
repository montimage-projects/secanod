import csv
import json

import pytest

from secanod_llm_engine.benchmark import (
    benchmark_fingerprint,
    run_benchmark,
    write_benchmark_report,
)
from secanod_llm_engine.config import EngineConfig
from secanod_llm_engine.detection.llm import LLMError, MockReasoningClient

FLOW_COLUMNS = [
    "flow_id",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "flow_start_timestamp",
    "total_flow_packets",
    "flow_total_ocpp16_heartbeat_packets",
    "label",
]
HEARTBEAT_LABEL = "cyberattack_ocpp16_dos_flooding_heartbeat"


def flow_row(flow_id, packets, label, heartbeat=1, seconds=0):
    return {
        "flow_id": flow_id,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 5000,
        "dst_port": 9000,
        "flow_start_timestamp": 1700000000000000 + seconds * 1_000_000,
        "total_flow_packets": packets,
        "flow_total_ocpp16_heartbeat_packets": heartbeat,
        "label": label,
    }


def write_flow_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FLOW_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return path


def benchmark_csvs(tmp_path, test_rows):
    train_rows = [
        flow_row(f"n{index}", 10 + index % 3, "normal", seconds=index) for index in range(40)
    ]
    train = write_flow_csv(tmp_path / "train.csv", train_rows)
    test = write_flow_csv(tmp_path / "test.csv", test_rows)
    return train, test


class AlwaysFailingReasoningClient:
    name = "always-failing-llm"
    version = "test"

    def assess(self, serialized_window):
        raise LLMError("LLM endpoint call failed: timed out")


def test_golden_benchmark_e2e_mock_llm(tmp_path):
    config = EngineConfig(window_seconds=10, window_step_seconds=10)
    report = run_benchmark(
        "data/golden/v0/ocpp16-app-layer-combined-train.csv.gz",
        "data/golden/v0/ocpp16-app-layer-combined-test.csv.gz",
        config,
        MockReasoningClient(),
    )
    assert report["schema_validated"] is True
    assert report["detections"] > 0
    assert report["t1_union"]["tp"] + report["t1_union"]["fp"] > 0
    gate = report["false_positive_reduction"]
    assert gate["correlated_gate_fp"] <= gate["t1_union_fp"]
    directory = write_benchmark_report(report, tmp_path)
    assert (directory / "benchmark.json").exists()
    payload = json.loads((directory / "benchmark.json").read_text())
    assert payload["run_id"] == report["run_id"]


@pytest.mark.parametrize(
    ("config", "expected_windows"),
    [
        (EngineConfig(signal_detectors=(("network_flow", "isolation_forest"),)), 1),
        (EngineConfig(scope_protocols=("MODBUS",)), 0),
    ],
)
def test_benchmark_rule_baseline_ignores_events_scoped_out(tmp_path, config, expected_windows):
    train, test = benchmark_csvs(tmp_path, [flow_row("attack", 100000, HEARTBEAT_LABEL, 40)])
    report = run_benchmark(train, test, config, MockReasoningClient())
    assert report["windows"] == expected_windows
    assert report["rule230_fixture_baseline"]["tp"] == 0


def test_benchmark_counts_only_emitted_windows_after_threat_scope(tmp_path):
    train, test = benchmark_csvs(tmp_path, [flow_row("attack", 100000, HEARTBEAT_LABEL, 40)])
    config = EngineConfig(scope_threat_classes=("fdi_chargingprofile",))
    report = run_benchmark(train, test, config, MockReasoningClient())
    assert report["detections"] == 0
    assert report["correlated_gate"]["tp"] == 1
    assert report["emitted_detections"]["tp"] == 0
    assert report["per_label_windows"][HEARTBEAT_LABEL] == {"windows": 1, "detected": 0}


def test_benchmark_fails_fast_instead_of_reporting_partial_t2_metrics(tmp_path):
    train, test = benchmark_csvs(tmp_path, [flow_row("attack", 100000, HEARTBEAT_LABEL, 40)])
    with pytest.raises(LLMError, match="timed out"):
        run_benchmark(train, test, EngineConfig(), AlwaysFailingReasoningClient())


GOLDEN_TRAIN = "data/golden/v0/ocpp16-app-layer-combined-train.csv.gz"
GOLDEN_TEST = "data/golden/v0/ocpp16-app-layer-combined-test.csv.gz"


def run_id(train, test, config, reasoning_name="mock-llm"):
    return f"run-{benchmark_fingerprint(train, test, config, reasoning_name)}"


def test_benchmark_fingerprint_preserves_legacy_default_run_id():
    # README.md, the verify feature map and the committed report pin this id.
    legacy_run_id = "run-503393f3b7865391"
    assert run_id(GOLDEN_TRAIN, GOLDEN_TEST, EngineConfig()) == legacy_run_id
    explicit_default = EngineConfig(window_seconds=10, window_step_seconds=10)
    assert run_id(GOLDEN_TRAIN, GOLDEN_TEST, explicit_default) == legacy_run_id


def test_benchmark_fingerprint_separates_differing_boundary_configurations():
    default = benchmark_fingerprint(GOLDEN_TRAIN, GOLDEN_TEST, EngineConfig(), "mock-llm")
    variants = [
        EngineConfig(scope_protocols=("OCPP_EXAMPLE",)),
        EngineConfig(scope_threat_classes=("dos_flooding_heartbeat",)),
        EngineConfig(window_seconds=20),
        EngineConfig(window_step_seconds=5),
        EngineConfig(min_independent_indicators=3),
        EngineConfig(signal_detectors=(("network_flow", "isolation_forest"),)),
    ]
    fingerprints = [
        benchmark_fingerprint(GOLDEN_TRAIN, GOLDEN_TEST, config, "mock-llm") for config in variants
    ]
    assert all(fingerprint != default for fingerprint in fingerprints)
    assert len(set(fingerprints)) == len(fingerprints)


def test_benchmark_fingerprint_canonicalises_boundary_ordering():
    first = EngineConfig(scope_protocols=("OCPP_EXAMPLE", "MODBUS"))
    second = EngineConfig(scope_protocols=("MODBUS", "OCPP_EXAMPLE"))
    assert benchmark_fingerprint(GOLDEN_TRAIN, GOLDEN_TEST, first, "mock-llm") == (
        benchmark_fingerprint(GOLDEN_TRAIN, GOLDEN_TEST, second, "mock-llm")
    )
