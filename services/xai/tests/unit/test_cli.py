from __future__ import annotations

import json
from pathlib import Path

import pytest

from secanod_xai import cli

FIXTURES = Path("tests/fixtures")


@pytest.fixture(autouse=True)
def _no_kafka_env(monkeypatch):
    for name in ("XAI_KAFKA_BOOTSTRAP_SERVERS", "XAI_CONFIG_FILE", "XAI_MODE", "XAI_UC"):
        monkeypatch.delenv(name, raising=False)


def test_explain_writes_json_and_html_and_reports_count(tmp_path, capsys):
    rc = cli.main(["explain", str(FIXTURES / "d1" / "a3"), "--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0
    assert out.strip().splitlines()[-1] == "published 1 reports on secanod.int.xai (in-memory bus)"
    assert len(list(tmp_path.glob("report--*.json"))) == 1
    assert len(list(tmp_path.glob("report--*.html"))) == 1


def test_explain_uc_override_is_written_into_report(tmp_path):
    assert cli.main(["explain", str(FIXTURES / "d1" / "a3"), "--out", str(tmp_path), "--uc", "UC1"]) == 0
    report = json.loads(next(tmp_path.glob("report--*.json")).read_text())
    assert report["payload"]["uc"] == "UC1"


def test_demo_reports_every_fixture_as_visible(tmp_path, capsys):
    rc = cli.main(["demo", "--out", str(tmp_path)])
    lines = capsys.readouterr().out.strip().splitlines()
    fixtures = list((FIXTURES / "d1").rglob("*.stix.json"))
    expected_causes = {
        "a1": "mitm",
        "a2": "mitm",
        "a3": "heartbeat-flood",
        "a4": "unauthorised-access-connection-flood",
    }
    assert rc == 0
    assert len(lines) == len(fixtures) + 1
    for line in lines[:-1]:
        attack = line.split(":", 1)[0]
        assert f"({expected_causes[attack]}, visible-by-alert-id)" in line
        assert line.endswith("visible-by-alert-id)")
    assert lines[-1].startswith(f"demo complete: {len(fixtures)} reports published on secanod.int.xai")
    assert {path.name for path in tmp_path.iterdir()} == {"a1", "a2", "a3", "a4"}


def test_missing_input_returns_2_with_error_prefix(tmp_path, capsys):
    rc = cli.main(["explain", str(tmp_path / "verify-unknown.json"), "--out", str(tmp_path)])
    assert rc == 2
    assert capsys.readouterr().err.startswith("secanod-xai: error:")


def test_serve_without_bootstrap_servers_exits():
    with pytest.raises(SystemExit, match="XAI_KAFKA_BOOTSTRAP_SERVERS"):
        cli.main(["serve"])


def test_serve_runs_kafka_service_with_configured_bootstrap(monkeypatch):
    seen = {}
    monkeypatch.setenv("XAI_KAFKA_BOOTSTRAP_SERVERS", "127.0.0.1:9")
    monkeypatch.setattr(cli, "run_kafka_service", lambda config: seen.setdefault("config", config))
    assert cli.main(["serve", "--mode", "template"]) == 0
    assert seen["config"].kafka.bootstrap_servers == "127.0.0.1:9"


def test_unknown_subcommand_is_rejected_by_argparse(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["verify-unknown"])
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err
