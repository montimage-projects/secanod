"""Unit checks for the probe-events delivery gate. No Docker or broker needed.

The gate is `test -f <manifest>` on a persistent volume, so a manifest left by
an earlier run must be gone before this run reads any input.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

INTEGRATION_DIR = Path(__file__).parents[1]
STALE_MANIFEST = '{"delivered": 1, "replayId": "earlier-run"}\n'
REPORTS = [
    "1000,3,unit,1700000000.000000,ip-event,198.18.0.1,0,198.18.0.1,192.0.2.20",
    "1000,3,unit,1700000001.000000,ip-event,198.18.0.1,0,198.18.0.1,192.0.2.20",
]


@pytest.fixture(scope="module")
def producer_module():
    path = INTEGRATION_DIR / "probe-events" / "produce.py"
    spec = importlib.util.spec_from_file_location("probe_events_produce", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_main(producer_module, monkeypatch, work: Path) -> int:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "produce.py",
            "--probe-reports",
            str(work / "probe"),
            "--replay-id-file",
            str(work / "replay-id"),
            "--stock-reports",
            str(work / "stock"),
            "--manifest",
            str(work / "manifest.json"),
        ],
    )
    return producer_module.main()


@pytest.mark.parametrize(
    ("replay_id_content", "error"),
    [(None, "probe replay id file is missing"), ("\n", "probe replay id file is empty")],
)
def test_stale_manifest_is_removed_before_input_is_read(
    producer_module, monkeypatch, tmp_path, replay_id_content, error
):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(STALE_MANIFEST, encoding="utf-8")
    if replay_id_content is not None:
        (tmp_path / "replay-id").write_text(replay_id_content, encoding="utf-8")

    with pytest.raises(RuntimeError, match=error):
        _run_main(producer_module, monkeypatch, tmp_path)

    assert not manifest.exists()


@pytest.mark.parametrize("stale", [True, False])
def test_manifest_is_absent_until_delivery_ends(producer_module, monkeypatch, tmp_path, stale):
    manifest = tmp_path / "manifest.json"
    if stale:
        manifest.write_text(STALE_MANIFEST, encoding="utf-8")
    (tmp_path / "replay-id").write_text("current-run\n", encoding="utf-8")
    reports = tmp_path / "probe" / "current-run"
    reports.mkdir(parents=True)
    (reports / "unit_0_data.csv").write_text("\n".join(REPORTS) + "\n", encoding="utf-8")
    manifest_seen: list[bool] = []

    class _FakeProducer:
        def __init__(self, _config):
            pass

        def produce(self, _topic, key=None, value=None, on_delivery=None):
            manifest_seen.append(manifest.exists())
            on_delivery(None, None)

        def poll(self, _timeout):
            return 0

        def flush(self, _timeout):
            manifest_seen.append(manifest.exists())
            return 0

    monkeypatch.setattr(producer_module, "Producer", _FakeProducer)

    assert _run_main(producer_module, monkeypatch, tmp_path) == 0

    assert manifest_seen == [False, False, False]
    written = json.loads(manifest.read_text(encoding="utf-8"))
    assert written["replayId"] == "current-run"
    assert written["delivered"] == 2
    assert written["failed"] == 0


def test_gate_window_default_matches_readme():
    compose = (INTEGRATION_DIR / "compose.probe-events.yaml").read_text(encoding="utf-8")
    readme = (INTEGRATION_DIR / "README.md").read_text(encoding="utf-8")

    healthcheck = re.search(
        r"probe-events-manifest\.json\"\]\n\s+interval: (\S+)\n\s+timeout: \S+\n"
        r"(?:\s+#.*\n)*\s+retries: (.+)\n",
        compose,
    )

    assert healthcheck is not None
    assert healthcheck.groups() == ("2s", "${PROBE_EVENTS_GATE_RETRIES:-60}")
    assert "`PROBE_EVENTS_GATE_RETRIES` (default `60`" in readme
