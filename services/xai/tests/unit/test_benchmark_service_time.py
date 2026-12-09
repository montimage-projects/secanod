from __future__ import annotations

import json
import subprocess
import sys


def test_benchmark_service_time_emits_synthetic_burst_measurements():
    completed = subprocess.run(  # noqa: S603 - fixed local interpreter and script arguments
        [
            sys.executable,
            "scripts/benchmark_service_time.py",
            "--alerts",
            "3",
            "--trace-events",
            "1",
            "--repeats",
            "1",
            "--workers",
            "2",
            "--revision",
            "test",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    result = json.loads(completed.stdout)

    assert result["benchmark"] == "secanod-xai-template-service-time"
    assert result["input"]["data_class"] == "public"
    assert result["input"]["alerts_per_run"] == 3
    assert result["input"]["workers"] == 2
    assert result["per_alert_service_ms"]["mean"] >= 0
    assert result["report_bytes"]["max"] > 0
    assert result["failures"] == 0
