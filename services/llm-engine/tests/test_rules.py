import csv
import gzip
import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from secanod_llm_engine.contracts import validate_message
from secanod_llm_engine.rules import generator
from secanod_llm_engine.rules.generator import (
    DockerMMTCompiler,
    RuleGenerationError,
    evaluate_rule230_fixture,
    generate_ocpp_heartbeat_rule,
    rule_envelope,
)


def test_rule_generation_uses_catalogue_and_exact_upstream_shape():
    generated = generate_ocpp_heartbeat_rule(
        "targets/ocpp-a3-heartbeat-flood.json", "rules/ocpp-plugin-catalogue.json"
    )
    assert "OCPP_EXAMPLE.action" in generated.xml
    assert "OCPP_EXAMPLE.message_type_id" in generated.xml
    assert "OCPP_EXAMPLE.charging_limit_x10" in generated.catalogue_attributes


def test_rule230_fixture_fires_on_a3_and_not_a1_a2():
    with gzip.open(
        "data/golden/v0/ocpp16-app-layer-combined-test.csv.gz",
        "rt",
        encoding="utf-8-sig",
        newline="",
    ) as handle:
        rows = list(csv.DictReader(handle))
    scores = evaluate_rule230_fixture(rows)
    assert scores["fires_on_a3"] is True
    assert scores["zero_fp_on_a1_a2"] is True


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker is unavailable")
def test_generated_rule_compiles_in_plugin_enabled_image(tmp_path):
    image = "secanod-llm-engine-mmt-ocpp:poc"
    inspect = subprocess.run(["docker", "image", "inspect", image], capture_output=True)
    if inspect.returncode != 0:
        pytest.skip("plugin-enabled MMT image is not built")
    generated = generate_ocpp_heartbeat_rule(
        "targets/ocpp-a3-heartbeat-flood.json", "rules/ocpp-plugin-catalogue.json"
    )
    ok, log, output = DockerMMTCompiler(image).compile(generated.xml, tmp_path)
    assert ok, log
    assert output is not None and output.stat().st_size > 0
    assert "Encoded 1 rules" in log


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker is unavailable")
def test_generated_rule_fires_in_plugin_enabled_probe(tmp_path):
    image = "secanod-llm-engine-mmt-ocpp:poc"
    inspect = subprocess.run(["docker", "image", "inspect", image], capture_output=True)
    if inspect.returncode != 0:
        pytest.skip("plugin-enabled MMT image is not built")
    input_dir = tmp_path / "input"
    output_dir = tmp_path / "output"
    input_dir.mkdir()
    output_dir.mkdir()
    subprocess.run(
        ["python3", "scripts/generate_ocpp_heartbeat_pcap.py", str(input_dir / "ocpp.pcap")],
        check=True,
        capture_output=True,
    )
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--name",
            "secanod-llm-engine-pytest-ocpp-fire",
            "--network",
            "none",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "-v",
            f"{input_dir}:/data/input:ro",
            "-v",
            f"{output_dir}:/data/output",
            image,
            "-p",
            "/data/input/ocpp.pcap",
            "-o",
            "/data/output",
            "-X",
            "output.format=JSON",
            "-X",
            "security.enable=true",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    reports = "".join(path.read_text() for path in output_dir.glob("*data.csv"))
    assert '"verdicts"' not in reports
    assert ',230,"detected"' in reports or ',230,"detected"' in reports
    assert "OCPP_EXAMPLE.action" in reports and "Heartbeat" in reports


TARGET = "targets/ocpp-a3-heartbeat-flood.json"
CATALOGUE = "rules/ocpp-plugin-catalogue.json"


def write_variant(tmp_path, source, name, **changes):
    data = json.loads(Path(source).read_text(encoding="utf-8"))
    data.update(changes)
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("target_changes", "catalogue_changes", "message"),
    [
        ({"protocol": "OTHER"}, {}, "absent from the plugin catalogue"),
        ({"action": "BootNotification"}, {}, "only OCPP Heartbeat CALL"),
        ({"message_type_id": 3}, {}, "only OCPP Heartbeat CALL"),
        ({}, {"attributes": [{"name": "action"}]}, "lacks attributes required"),
        ({}, {"transport_attributes": ["ip.src"]}, "lacks session/time attributes"),
    ],
)
def test_rule_generation_rejects_inconsistent_context(
    tmp_path, target_changes, catalogue_changes, message
):
    target = write_variant(tmp_path, TARGET, "target.json", **target_changes)
    catalogue = write_variant(tmp_path, CATALOGUE, "catalogue.json", **catalogue_changes)
    with pytest.raises(RuleGenerationError, match=message):
        generate_ocpp_heartbeat_rule(target, catalogue)


def test_rule_generation_rejects_template_without_required_tokens(monkeypatch, tmp_path):
    template = tmp_path / "template.xml"
    template.write_text("<beginning></beginning>", encoding="utf-8")
    monkeypatch.setattr(generator, "TEMPLATE_PATH", template)
    with pytest.raises(RuleGenerationError, match="lost required token"):
        generate_ocpp_heartbeat_rule(TARGET, CATALOGUE)


def test_rule_id_is_deterministic():
    first = generate_ocpp_heartbeat_rule(TARGET, CATALOGUE)
    second = generate_ocpp_heartbeat_rule(TARGET, CATALOGUE)
    assert first.rule_id == second.rule_id
    assert first.rule_id.startswith("ocpp-heartbeat-flood-")


def fake_docker(monkeypatch, returncode, write_output):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if write_output:
            host_dir = command[command.index("-v") + 1].split(":")[0]
            Path(host_dir, Path(command[-2]).name).write_bytes(b"\x7fELF")
        return subprocess.CompletedProcess(command, returncode, stdout="out ", stderr="err")

    monkeypatch.setattr(generator.subprocess, "run", run)
    return calls


def test_docker_compiler_runs_isolated_prefixed_container(monkeypatch, tmp_path):
    calls = fake_docker(monkeypatch, 0, write_output=True)
    ok, log, output = DockerMMTCompiler("img:tag").compile("<xml/>", tmp_path / "w", stem="r1")
    (command,) = calls
    assert ok is True
    assert log == "out err"
    assert output == tmp_path / "w" / "r1.so"
    assert (tmp_path / "w" / "r1.xml").read_text() == "<xml/>"
    assert command[command.index("--network") + 1] == "none"
    assert command[command.index("--name") + 1].startswith("secanod-llm-engine-rule-compile-")
    assert "--rm" in command
    assert command[-3:] == ["img:tag", "/data/r1.so", "/data/r1.xml"]


@pytest.mark.parametrize(("returncode", "write_output"), [(1, True), (0, False)])
def test_docker_compiler_reports_failure(monkeypatch, tmp_path, returncode, write_output):
    fake_docker(monkeypatch, returncode, write_output)
    ok, _, output = DockerMMTCompiler().compile("<xml/>", tmp_path, stem="r1")
    assert ok is False
    if not write_output:
        assert output is None


def test_rule_envelope_is_schema_valid_and_deterministic():
    generated = generate_ocpp_heartbeat_rule(TARGET, CATALOGUE)
    scores = {"compile": True, "fixture": None}
    when = datetime(2026, 1, 1, 1, tzinfo=timezone(timedelta(hours=1)))
    message = rule_envelope(generated, "log", scores, "secanod.llm-engine.test", when)
    validate_message(message, "o8-rule-proposed.schema.json")
    assert message["timestamp"] == "2026-01-01T00:00:00Z"
    assert message["payload"]["reviewStatus"] == "proposed"
    again = rule_envelope(generated, "other log", scores, "secanod.llm-engine.test", when)
    assert again["eventId"] == message["eventId"]


def test_rule230_fixture_counts_each_case_and_flags_false_positives():
    rows = [
        {
            "label": "cyberattack_ocpp16_dos_flooding_heartbeat",
            "flow_total_ocpp16_heartbeat_packets": "11",
        },
        {
            "label": "cyberattack_ocpp16_dos_flooding_heartbeat",
            "flow_total_ocpp16_heartbeat_packets": "",
        },
        {"label": "cyberattack_ocpp16_doc_idtag", "flow_total_ocpp16_heartbeat_packets": "50"},
        {"label": "normal", "flow_total_ocpp16_heartbeat_packets": "99"},
    ]
    scores = evaluate_rule230_fixture(rows)
    assert scores["A3_dos_flooding_heartbeat"] == {"rows": 2, "fired": 1}
    assert scores["A2_doc_idtag"] == {"rows": 1, "fired": 1}
    assert scores["A1_fdi_chargingprofile"] == {"rows": 0, "fired": 0}
    assert scores["fires_on_a3"] is True
    assert scores["zero_fp_on_a1_a2"] is False
