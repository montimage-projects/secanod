import errno
import json
import logging
import os
import runpy
import subprocess
import sys
import textwrap
import time
from types import SimpleNamespace

import pytest

from secanod_llm_engine import cli
from secanod_llm_engine.detection.llm import (
    LLMError,
    MockReasoningClient,
    OpenAICompatibleReasoningClient,
)
from secanod_llm_engine.ingest.flows import load_ocpp_app_csv
from secanod_llm_engine.models import T1Indicator
from secanod_llm_engine.pipeline import run_pipeline

ENGINE_ENV = (
    "SECANOD_MIN_INDEPENDENT_INDICATORS",
    "PROFILE",
    "LLM_BASE_URL",
    "SECANOD_INSTANCE",
    "SECANOD_FEEDBACK_TOPIC",
)
HEADER = "flow_id,src_ip,dst_ip,src_port,dst_port,flow_start_timestamp,total_flow_packets,label"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ENGINE_ENV:
        monkeypatch.delenv(name, raising=False)


def spaced_flow_csv(path, rows):
    """Flow CSV where every row lands in its own non-overlapping window."""
    lines = [HEADER]
    for index, (packets, label) in enumerate(rows):
        # Distinct minute-separated timestamps: with 10 s windows each row
        # produces exactly one gated window.
        lines.append(
            f"f{index},10.0.0.1,10.0.0.2,5000,9000,{1700000000000000 + index * 60_000_000},"
            f"{packets},{label}"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def flow_csv(path, rows):
    lines = [HEADER]
    for index, (packets, label) in enumerate(rows):
        lines.append(
            f"f{index},10.0.0.1,10.0.0.2,5000,9000,{1700000000000000 + index * 1000000},"
            f"{packets},{label}"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_help_lists_subcommands(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for command in ("train", "detect", "benchmark", "generate-rule", "normalize-mmt"):
        assert command in out


def test_module_entry_point_runs_cli(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["secanod_llm_engine", "--help"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("secanod_llm_engine", run_name="__main__")
    assert exc.value.code == 0


def test_configuration_error_returns_exit_code_2(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("SECANOD_MIN_INDEPENDENT_INDICATORS", "1")
    code = cli.main(
        ["train", "--train-csv", str(tmp_path / "x.csv"), "--model-out", str(tmp_path / "m")]
    )
    assert code == 2
    assert capsys.readouterr().err.startswith("error: secAnoD-01 AC3")
    assert not (tmp_path / "m").exists()


def test_profile_option_is_loaded(tmp_path):
    profile = tmp_path / "p.yaml"
    profile.write_text("uc: UC2\n", encoding="utf-8")
    args = cli.build_parser().parse_args(
        ["--config", str(profile), "normalize-mmt", "--input", "x"]
    )
    assert cli._config(args).uc == "UC2"


def test_reasoning_client_is_mock_unless_live_flag_is_set():
    config = cli.EngineConfig()
    assert isinstance(cli._reasoning(SimpleNamespace(live_llm=False), config), MockReasoningClient)
    assert isinstance(cli._reasoning(SimpleNamespace(), config), MockReasoningClient)
    live = cli._reasoning(SimpleNamespace(live_llm=True), config)
    assert isinstance(live, OpenAICompatibleReasoningClient)


def test_train_uses_signals_from_config(tmp_path, capsys):
    profile = tmp_path / "scoped.yaml"
    profile.write_text(
        "signals:\n  network_flow:\n    detector: isolation_forest\n",
        encoding="utf-8",
    )
    rows = [(10 + index % 3, "normal") for index in range(40)]
    train = flow_csv(tmp_path / "train.csv", rows)
    model = tmp_path / "t1.joblib"
    code = cli.main(
        ["--config", str(profile), "train", "--train-csv", str(train), "--model-out", str(model)]
    )
    assert code == 0
    assert "trained signals=['network_flow']" in capsys.readouterr().out


def test_train_then_detect_publishes_schema_valid_detections(tmp_path, capsys):
    rows = [(10 + index % 3, "normal") for index in range(40)]
    train = flow_csv(tmp_path / "train.csv", rows)
    test = flow_csv(tmp_path / "test.csv", rows[:5] + [(100000, "attack")])
    model = tmp_path / "t1.joblib"
    assert cli.main(["train", "--train-csv", str(train), "--model-out", str(model)]) == 0
    assert "trained signals=['application_behavior', 'network_flow']" in capsys.readouterr().out
    out_dir = tmp_path / "out"
    code = cli.main(
        ["detect", "--input-csv", str(test), "--model", str(model), "--output-dir", str(out_dir)]
    )
    assert code == 0
    summary = capsys.readouterr().out
    detections = int(summary.split("detections=")[1].split()[0])
    published = out_dir / "secanod.int.detections.jsonl"
    lines = published.read_text().splitlines() if published.exists() else []
    assert len(lines) == detections


def test_chunked_detect_output_matches_batch_for_small_input(tmp_path, capsys):
    rows = [(10 + index % 3, "normal") for index in range(40)]
    train = flow_csv(tmp_path / "train.csv", rows)
    test_rows = [(10 + index % 3, "normal") for index in range(11)] + [(100000, "attack")]
    test = flow_csv(tmp_path / "test.csv", test_rows)
    model = tmp_path / "t1.joblib"
    assert cli.main(["train", "--train-csv", str(train), "--model-out", str(model)]) == 0
    capsys.readouterr()
    out_dir = tmp_path / "out"

    code = cli.main(
        [
            "detect",
            "--input-csv",
            str(test),
            "--model",
            str(model),
            "--output-dir",
            str(out_dir),
            "--chunk-size",
            "2",
        ]
    )

    assert code == 0
    expected = run_pipeline(
        load_ocpp_app_csv(test, uc="UC5"),
        cli.EngineConfig(),
        cli.T1IsolationForestDetector.load(model),
        MockReasoningClient(),
    ).detections
    assert expected
    lines = (out_dir / "secanod.int.detections.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in lines] == expected


def test_chunked_detect_output_matches_batch_for_small_out_of_order_input(tmp_path, capsys):
    rows = [(10 + index % 3, "normal") for index in range(40)]
    train = flow_csv(tmp_path / "train.csv", rows)
    test_rows = [(10 + index % 3, "normal") for index in range(11)] + [(100000, "attack")]
    test = flow_csv(tmp_path / "test.csv", test_rows)
    lines = test.read_text(encoding="utf-8").splitlines()
    test.write_text("\n".join([lines[0], *reversed(lines[1:])]) + "\n", encoding="utf-8")
    model = tmp_path / "t1.joblib"
    assert cli.main(["train", "--train-csv", str(train), "--model-out", str(model)]) == 0
    capsys.readouterr()
    out_dir = tmp_path / "out"

    code = cli.main(
        [
            "detect",
            "--input-csv",
            str(test),
            "--model",
            str(model),
            "--output-dir",
            str(out_dir),
            "--chunk-size",
            "2",
        ]
    )

    assert code == 0
    expected = run_pipeline(
        load_ocpp_app_csv(test, uc="UC5"),
        cli.EngineConfig(),
        cli.T1IsolationForestDetector.load(model),
        MockReasoningClient(),
    ).detections
    assert expected
    output_lines = (
        (out_dir / "secanod.int.detections.jsonl").read_text(encoding="utf-8").splitlines()
    )
    assert [json.loads(line) for line in output_lines] == expected


def test_detect_rejects_non_positive_chunk_size(tmp_path, capsys):
    model = tmp_path / "t1.joblib"
    model.write_text("unused", encoding="utf-8")
    code = cli.main(
        [
            "detect",
            "--input-csv",
            "x.csv",
            "--model",
            str(model),
            "--output-dir",
            str(tmp_path),
            "--chunk-size",
            "0",
        ]
    )
    assert code == 2
    assert "chunk size must be positive" in capsys.readouterr().err


def test_interrupted_detect_leaves_valid_partial_jsonl(monkeypatch, tmp_path):
    class InterruptingDetector:
        def __init__(self):
            self.calls = 0

        def inspect_window(self, window):
            self.calls += 1
            if self.calls == 2:
                raise KeyboardInterrupt
            source = window.events[0].event_id
            return [
                T1Indicator(
                    signal="network_flow", score=0.9, source_event_id=source, detector="test"
                ),
                T1Indicator(
                    signal="application_behavior",
                    score=0.8,
                    source_event_id=source,
                    detector="test",
                ),
            ]

    rows = [(10, "normal") for _ in range(12)]
    test = flow_csv(tmp_path / "test.csv", rows)
    model = tmp_path / "t1.joblib"
    model.write_text("unused by the test double", encoding="utf-8")
    monkeypatch.setattr(cli.T1IsolationForestDetector, "load", lambda _path: InterruptingDetector())
    out_dir = tmp_path / "out"

    with pytest.raises(KeyboardInterrupt):
        cli.main(
            [
                "detect",
                "--input-csv",
                str(test),
                "--model",
                str(model),
                "--output-dir",
                str(out_dir),
            ]
        )

    published = out_dir / "secanod.int.detections.jsonl"
    lines = published.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    detection = json.loads(lines[0])
    assert detection["eventType"] == "AnomalyClassified"


@pytest.mark.skipif(os.name != "posix", reason="SIGTERM and FIFOs require a POSIX platform")
def test_sigterm_during_detect_leaves_valid_partial_jsonl(tmp_path):
    rows = [(10 + index % 3, "normal") for index in range(20)]
    train = flow_csv(tmp_path / "train.csv", rows)
    model = tmp_path / "t1.joblib"
    assert cli.main(["train", "--train-csv", str(train), "--model-out", str(model)]) == 0

    input_fifo = tmp_path / "flows.fifo"
    os.mkfifo(input_fifo)
    out_dir = tmp_path / "out"
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "secanod_llm_engine",
            "detect",
            "--input-csv",
            str(input_fifo),
            "--model",
            str(model),
            "--output-dir",
            str(out_dir),
            "--chunk-size",
            "10",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    writer_fd = None
    try:
        deadline = time.monotonic() + 5
        while writer_fd is None:
            if process.poll() is not None:
                raise AssertionError("detect exited before the input FIFO opened")
            if time.monotonic() > deadline:
                raise AssertionError("detect did not open the input FIFO")
            try:
                writer_fd = os.open(input_fifo, os.O_WRONLY | os.O_NONBLOCK)
            except OSError as exc:
                if exc.errno != errno.ENXIO:
                    raise
                time.sleep(0.01)

        lines = [HEADER]
        for index in range(80):
            lines.append(
                f"f{index},10.0.0.1,10.0.0.2,5000,9000,"
                f"{1700000000000000 + index * 1000000},100000,attack"
            )
        remaining = memoryview(("\n".join(lines) + "\n").encode("utf-8"))
        deadline = time.monotonic() + 10
        while remaining:
            if process.poll() is not None:
                raise AssertionError("detect exited while the input FIFO was fed")
            if time.monotonic() > deadline:
                raise AssertionError("timed out feeding the input FIFO")
            try:
                written = os.write(writer_fd, remaining)
            except BlockingIOError:
                time.sleep(0.01)
            else:
                remaining = remaining[written:]

        published = out_dir / "secanod.int.detections.jsonl"
        deadline = time.monotonic() + 5
        while not published.exists() or not published.read_text(encoding="utf-8").strip():
            if process.poll() is not None:
                raise AssertionError("detect exited before publishing a partial detection")
            if time.monotonic() > deadline:
                raise AssertionError("detect published nothing while input remained open")
            time.sleep(0.01)

        process.terminate()
        try:
            process.communicate(timeout=5)
        except subprocess.TimeoutExpired as exc:
            process.kill()
            process.communicate()
            raise AssertionError("detect did not exit after SIGTERM") from exc
    finally:
        if writer_fd is not None:
            os.close(writer_fd)
        if process.poll() is None:
            process.kill()
            process.communicate()

    output_lines = published.read_text(encoding="utf-8").splitlines()
    assert output_lines
    for line in output_lines:
        assert json.loads(line)["eventType"] == "AnomalyClassified"


def test_consume_feedback_topic_flag_env_and_default(monkeypatch):
    args = cli.build_parser().parse_args(["consume"])
    assert args.feedback_topic == "secanod.int.feedback"

    monkeypatch.setenv("SECANOD_FEEDBACK_TOPIC", "custom.feedback")
    args = cli.build_parser().parse_args(["consume"])
    assert args.feedback_topic == "custom.feedback"

    args = cli.build_parser().parse_args(["consume", "--feedback-topic", "flag.feedback"])
    assert args.feedback_topic == "flag.feedback"


def test_consume_subscribes_to_input_and_feedback_topics(monkeypatch, capsys):
    captured = {}

    class FakeKafkaConsumer:
        def __init__(self, bootstrap_servers, topics, group_id):
            captured["topics"] = topics

    class FakeKafkaPublisher:
        def __init__(self, bootstrap_servers):
            captured["bootstrap_servers"] = bootstrap_servers

    class FakeStreamingEngine:
        def __init__(self, **kwargs):
            captured["feedback_topic"] = kwargs["feedback_topic"]

        def run(self, poll_timeout):
            captured["poll_timeout"] = poll_timeout

    monkeypatch.setattr(cli, "KafkaEnvelopeConsumer", FakeKafkaConsumer)
    monkeypatch.setattr(cli, "KafkaPublisher", FakeKafkaPublisher)
    monkeypatch.setattr(cli, "StreamingEngine", FakeStreamingEngine)
    monkeypatch.setattr(cli, "build_streaming_detector", lambda config: object())

    assert cli.main(["consume", "--bootstrap-servers", "broker:9092"]) == 0

    assert captured["topics"] == ["secanod.int.events", "secanod.int.feedback"]
    assert captured["feedback_topic"] == "secanod.int.feedback"
    printed = json.loads(capsys.readouterr().out)
    assert printed["feedback_topic"] == "secanod.int.feedback"


def test_consume_rejects_identical_input_and_feedback_topics(monkeypatch, capsys):
    constructed = []

    class FakeKafkaConsumer:
        def __init__(self, bootstrap_servers, topics, group_id):
            constructed.append("consumer")

    class FakeKafkaPublisher:
        def __init__(self, bootstrap_servers):
            constructed.append("publisher")

    class FakeStreamingEngine:
        def __init__(self, **kwargs):
            constructed.append("engine")

    monkeypatch.setattr(cli, "KafkaEnvelopeConsumer", FakeKafkaConsumer)
    monkeypatch.setattr(cli, "KafkaPublisher", FakeKafkaPublisher)
    monkeypatch.setattr(cli, "StreamingEngine", FakeStreamingEngine)
    monkeypatch.setattr(cli, "build_streaming_detector", lambda config: object())

    code = cli.main(
        ["consume", "--input-topic", "shared.topic", "--feedback-topic", "shared.topic"]
    )

    assert code == 2
    assert constructed == []
    err = capsys.readouterr().err
    assert "input-topic and feedback-topic must be different" in err
    assert "shared.topic" in err


def test_consume_configures_info_logging_before_running(monkeypatch, capsys):
    calls = []

    def fake_basic_config(**kwargs):
        calls.append(("basicConfig", kwargs))

    class FakeKafkaConsumer:
        def __init__(self, bootstrap_servers, topics, group_id):
            pass

    class FakeKafkaPublisher:
        def __init__(self, bootstrap_servers):
            pass

    class FakeStreamingEngine:
        def __init__(self, **kwargs):
            pass

        def run(self, poll_timeout):
            calls.append(("run", {}))

    monkeypatch.setattr(cli.logging, "basicConfig", fake_basic_config)
    monkeypatch.setattr(cli, "KafkaEnvelopeConsumer", FakeKafkaConsumer)
    monkeypatch.setattr(cli, "KafkaPublisher", FakeKafkaPublisher)
    monkeypatch.setattr(cli, "StreamingEngine", FakeStreamingEngine)
    monkeypatch.setattr(cli, "build_streaming_detector", lambda config: object())

    assert cli.main(["consume", "--bootstrap-servers", "broker:9092"]) == 0

    assert [name for name, _ in calls][:2] == ["basicConfig", "run"]
    assert calls[0][1]["level"] == logging.INFO
    # The message-only format keeps each emitted line the structured JSON
    # record itself, so the consume output stays machine-parseable.
    assert calls[0][1]["format"] == "%(message)s"


def test_consume_logging_emits_feedback_record_in_fresh_process():
    # A default Python process has no root handlers and an effective WARNING
    # level, so the structured INFO feedback record only appears because the
    # consume runtime configures logging. Reproduce that fresh process here.
    script = textwrap.dedent(
        """
        import json

        from secanod_llm_engine.cli import configure_consume_logging
        from secanod_llm_engine.config import EngineConfig
        from secanod_llm_engine.detection.llm import MockReasoningClient
        from secanod_llm_engine.streaming import MMTEvidenceDetector, StreamingEngine

        configure_consume_logging()


        class Message:
            def __init__(self, value):
                self._value = value

            def error(self):
                return None

            def value(self):
                return self._value

            def topic(self):
                return "secanod.int.feedback"

            def partition(self):
                return 0

            def offset(self):
                return 0


        class Consumer:
            def poll(self, timeout):
                return None

            def commit(self, message, asynchronous=False):
                pass

            def close(self):
                pass


        class Publisher:
            def publish(self, topic, message):
                pass


        envelope = {
            "eventId": "00000000-0000-4000-8000-0000000000fb",
            "eventType": "AlertFeedbackSubmitted",
            "eventSource": "secanod.gateway",
            "timestamp": "2026-12-06T01:30:00.000Z",
            "specVersion": "1.0",
            "payload": {
                "feedbackId": "fb-test-fp",
                "uc": "UC5",
                "type": "false_positive",
                "alertId": "bundle--11111111-1111-4111-8111-111111111111",
                "reason": "benign scanner",
            },
        }
        engine = StreamingEngine(
            consumer=Consumer(),
            publisher=Publisher(),
            config=EngineConfig(),
            detector=MMTEvidenceDetector(),
            reasoning=MockReasoningClient(),
            output_topic="secanod.int.detections",
        )
        handled = engine.handle_message(Message(json.dumps(envelope).encode()))
        print(f"handled={handled}")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0
    assert "handled=True" in result.stdout
    feedback_lines = [
        line for line in result.stderr.splitlines() if "operator_feedback_received" in line
    ]
    assert len(feedback_lines) == 1
    # The emitted line is the structured JSON record itself: it parses as JSON
    # and carries the feedback identifiers without free-text reason or the
    # operator identity.
    record = json.loads(feedback_lines[0])
    assert record["event"] == "operator_feedback_received"
    assert record["feedbackId"] == "fb-test-fp"
    assert "reason" not in record
    assert "operator" not in record
    assert "benign scanner" not in result.stderr


class FailingAfterReasoningClient:
    """Reasoning double that fails with ``LLMError`` on call ``fail_on``."""

    name = "flaky-llm"
    version = "test"

    def __init__(self, fail_on: int):
        self.fail_on = fail_on
        self.calls = 0

    def assess(self, serialized_window):
        self.calls += 1
        if self.calls == self.fail_on:
            raise LLMError("LLM endpoint call failed: timed out")
        return MockReasoningClient().assess(serialized_window)


def test_detect_continues_after_single_llm_error_and_marks_incomplete(
    tmp_path, monkeypatch, capsys
):
    rows = [(10 + index % 3, "normal") for index in range(40)]
    train = spaced_flow_csv(tmp_path / "train.csv", rows)
    test = spaced_flow_csv(tmp_path / "test.csv", [(100000, "attack")] * 5)
    model = tmp_path / "t1.joblib"
    assert cli.main(["train", "--train-csv", str(train), "--model-out", str(model)]) == 0
    capsys.readouterr()
    flaky = FailingAfterReasoningClient(fail_on=2)
    monkeypatch.setattr(cli, "_reasoning", lambda args, config: flaky)
    out_dir = tmp_path / "out"
    code = cli.main(
        ["detect", "--input-csv", str(test), "--model", str(model), "--output-dir", str(out_dir)]
    )
    assert code == 0
    captured = capsys.readouterr()
    published = out_dir / "secanod.int.detections.jsonl"
    lines = published.read_text().splitlines() if published.exists() else []
    # The failing call neither aborts the run nor discards the successful ones.
    assert flaky.calls == 5
    assert len(lines) >= 1
    assert "incomplete: 1 window(s) skipped due to T2 errors" in captured.err
    assert "timed out" in captured.err


def test_detect_fail_fast_aborts_on_first_llm_error(tmp_path, monkeypatch, capsys):
    rows = [(10 + index % 3, "normal") for index in range(40)]
    train = spaced_flow_csv(tmp_path / "train.csv", rows)
    test = spaced_flow_csv(tmp_path / "test.csv", [(100000, "attack")] * 5)
    model = tmp_path / "t1.joblib"
    assert cli.main(["train", "--train-csv", str(train), "--model-out", str(model)]) == 0
    capsys.readouterr()
    flaky = FailingAfterReasoningClient(fail_on=1)
    monkeypatch.setattr(cli, "_reasoning", lambda args, config: flaky)
    code = cli.main(
        [
            "detect",
            "--input-csv",
            str(test),
            "--model",
            str(model),
            "--output-dir",
            str(tmp_path / "out"),
            "--fail-fast",
        ]
    )
    assert code == 2
    assert "timed out" in capsys.readouterr().err
    assert not (tmp_path / "out" / "secanod.int.detections.jsonl").exists()


def test_benchmark_prints_run_summary(monkeypatch, tmp_path, capsys):
    report = {"run_id": "run-x", "detections": 3}
    monkeypatch.setattr(cli, "run_benchmark", lambda *args: report)
    monkeypatch.setattr(cli, "write_benchmark_report", lambda rep, out: tmp_path / rep["run_id"])
    code = cli.main(
        ["benchmark", "--train-csv", "a", "--test-csv", "b", "--output-dir", str(tmp_path)]
    )
    assert code == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed == {"detections": 3, "output": str(tmp_path / "run-x"), "run_id": "run-x"}


def test_normalize_mmt_prints_one_json_event_per_line(capsys):
    code = cli.main(
        ["normalize-mmt", "--input", "tests/fixtures/mmt/mmt-security-synscan-sample.jsonl"]
    )
    assert code == 0
    events = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert any(item["signal_type"] == "rule_alert" for item in events)
    assert all("coverage_start" not in item and "coverage_end" not in item for item in events)


def test_generate_rule_without_compile_reads_plain_csv(tmp_path, capsys):
    csv_path = tmp_path / "rows.csv"
    csv_path.write_text(
        "label,flow_total_ocpp16_heartbeat_packets\ncyberattack_ocpp16_dos_flooding_heartbeat,40\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "rules"
    code = cli.main(["generate-rule", "--test-csv", str(csv_path), "--output-dir", str(out_dir)])
    assert code == 0
    assert "compile=False" in capsys.readouterr().out
    (line,) = (out_dir / "secanod.int.rules.jsonl").read_text().splitlines()
    payload = json.loads(line)["payload"]
    assert payload["compileLog"] == "compile not requested"
    assert payload["scores"]["fixture"]["fires_on_a3"] is True


def test_generate_rule_with_compile_uses_named_image(monkeypatch, tmp_path, capsys):
    calls = []

    class FakeCompiler:
        def __init__(self, image):
            calls.append(image)

        def compile(self, xml, workdir, stem):
            assert "OCPP_EXAMPLE.action" in xml
            return True, "Encoded 1 rules", workdir / f"{stem}.so"

    monkeypatch.setattr(cli, "DockerMMTCompiler", FakeCompiler)
    code = cli.main(
        [
            "generate-rule",
            "--compile",
            "--compiler-image",
            "secanod-llm-engine-test:x",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert code == 0
    assert calls == ["secanod-llm-engine-test:x"]
    assert "compile=True" in capsys.readouterr().out


def test_finetune_prepare_prints_manifest(monkeypatch, tmp_path, capsys):
    manifest = {"pipeline": "llm-finetune", "config": str(tmp_path / "c.yaml")}
    monkeypatch.setattr(cli, "prepare_finetune_workspace", lambda **kwargs: manifest)
    code = cli.main(
        [
            "finetune-prepare",
            "--train-jsonl",
            "data.jsonl",
            "--output-dir",
            str(tmp_path),
            "--llmtune-root",
            str(tmp_path),
        ]
    )
    assert code == 0
    assert json.loads(capsys.readouterr().out) == manifest


def test_registry_register_and_list_round_trip(tmp_path, capsys):
    artifact = tmp_path / "artifact.bin"
    artifact.write_text("x", encoding="utf-8")
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}"}\n', encoding="utf-8")
    registry = tmp_path / "registry"
    code = cli.main(
        [
            "registry-register",
            "--registry-dir",
            str(registry),
            "--name",
            "edge",
            "--artifact",
            str(artifact),
            "--base-model",
            "base",
            "--training-data",
            str(data),
        ]
    )
    assert code == 0
    registered = json.loads(capsys.readouterr().out)
    assert registered["version"] == "v1"
    assert cli.main(["registry-list", "--registry-dir", str(registry)]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["name"] == "edge"


def test_benchmark_model_command_rejects_remote_endpoint(tmp_path, capsys):
    code = cli.main(
        [
            "benchmark-model",
            "--registry-dir",
            str(tmp_path),
            "--name",
            "m",
            "--version",
            "v1",
            "--test-jsonl",
            "x.jsonl",
            "--output-dir",
            str(tmp_path),
            "--endpoint-url",
            "https://example.com",
        ]
    )
    assert code == 2
    assert "must be local" in capsys.readouterr().err


def test_finetune_run_rejects_missing_explicit_config(tmp_path, capsys):
    code = cli.main(
        [
            "finetune-run",
            "--config",
            str(tmp_path / "missing.yaml"),
            "--output-dir",
            str(tmp_path),
            "--llmtune-root",
            str(tmp_path),
        ]
    )
    assert code == 2
    assert "config does not exist" in capsys.readouterr().err
