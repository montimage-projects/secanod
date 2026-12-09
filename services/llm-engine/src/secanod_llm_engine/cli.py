"""Command-line interface for the POC engine."""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from secanod_llm_engine.benchmark import run_benchmark, write_benchmark_report
from secanod_llm_engine.config import ConfigurationError, EngineConfig
from secanod_llm_engine.contracts import validate_message
from secanod_llm_engine.detection.llm import MockReasoningClient, OpenAICompatibleReasoningClient
from secanod_llm_engine.detection.t1 import T1IsolationForestDetector
from secanod_llm_engine.finetuning import (
    build_llmtune_config,
    prepare_finetune_workspace,
    run_llmtune,
    write_llmtune_config,
)
from secanod_llm_engine.ingest.flows import iter_ocpp_app_csv_chunks, load_ocpp_app_csv
from secanod_llm_engine.ingest.mmt import parse_mmt_jsonl
from secanod_llm_engine.model_benchmark import benchmark_registered_model
from secanod_llm_engine.model_registry import ModelRegistry
from secanod_llm_engine.pipeline import run_pipeline_incremental
from secanod_llm_engine.publishing import KafkaPublisher, LocalTopicPublisher
from secanod_llm_engine.rules.generator import (
    DockerMMTCompiler,
    evaluate_rule230_fixture,
    generate_ocpp_heartbeat_rule,
    rule_envelope,
)
from secanod_llm_engine.streaming import (
    KafkaEnvelopeConsumer,
    StreamingEngine,
    build_streaming_detector,
)


def _config(args: argparse.Namespace) -> EngineConfig:
    return EngineConfig.from_file(args.config)


def _reasoning(args: argparse.Namespace, config: EngineConfig):
    if getattr(args, "live_llm", False):
        return OpenAICompatibleReasoningClient(config)
    return MockReasoningClient()


def cmd_train(args: argparse.Namespace) -> int:
    config = _config(args)
    events = load_ocpp_app_csv(args.train_csv, uc=config.uc)
    detector = T1IsolationForestDetector.train(
        events, list(config.detector_signals("isolation_forest"))
    )
    detector.save(args.model_out)
    print(f"trained signals={sorted(detector.models)} output={args.model_out}")
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    config = _config(args)
    if args.chunk_size <= 0:
        raise ValueError("chunk size must be positive")
    detector = T1IsolationForestDetector.load(args.model)
    publisher = LocalTopicPublisher(args.output_dir)

    def publish_detection(message: dict) -> None:
        validate_message(message, "o5-anomaly-classified.schema.json")
        publisher.publish("secanod.int.detections", message)

    chunks = iter_ocpp_app_csv_chunks(args.input_csv, uc=config.uc, chunk_size=args.chunk_size)
    result = run_pipeline_incremental(
        chunks,
        config,
        detector,
        _reasoning(args, config),
        on_detection=publish_detection,
        fail_fast=args.fail_fast,
    )
    print(
        f"windows={result.window_count} detections={result.detection_count} "
        f"output={args.output_dir}"
    )
    if result.failed_windows:
        # Explicit incomplete marker (#35): partial results are still
        # published, but the skipped windows are recorded so the run cannot
        # be mistaken for a complete offline evaluation.
        skipped = ", ".join(item["window"] for item in result.failed_windows)
        print(
            f"incomplete: {len(result.failed_windows)} window(s) skipped due to T2 errors: "
            f"{skipped}",
            file=sys.stderr,
        )
        for item in result.failed_windows:
            print(f"  window {item['window']}: {item['error']}", file=sys.stderr)
    if result.out_of_taxonomy_labels:
        flagged = ", ".join(
            f"{item['window']}={item['label']!r}" for item in result.out_of_taxonomy_labels
        )
        print(
            f"out_of_taxonomy_labels={len(result.out_of_taxonomy_labels)} flagged: {flagged}",
            file=sys.stderr,
        )
    return 0


def configure_consume_logging() -> None:
    """Configure root logging so the consume runtime emits its structured records.

    The streaming engine records each accepted operator-feedback item as an
    INFO structured log record; without a configured root handler and level a
    default Python process silently drops it. The message-only format keeps
    each emitted line the structured JSON record itself, so it stays
    machine-parseable. ``logging.basicConfig`` is a no-op when the embedding
    process already installed root handlers, so deployments that preconfigure
    logging keep their own setup.
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
    )


def cmd_consume(args: argparse.Namespace) -> int:
    configure_consume_logging()
    if args.input_topic == args.feedback_topic:
        raise ValueError(
            "consume input-topic and feedback-topic must be different topics; "
            f"both are {args.input_topic!r}, which would misroute feedback as detection input"
        )
    config = _config(args)
    consumer = KafkaEnvelopeConsumer(
        args.bootstrap_servers,
        list(dict.fromkeys([args.input_topic, args.feedback_topic])),
        args.group_id,
    )
    publisher = KafkaPublisher(args.bootstrap_servers)
    engine = StreamingEngine(
        consumer=consumer,
        publisher=publisher,
        config=config,
        detector=build_streaming_detector(config),
        reasoning=_reasoning(args, config),
        output_topic=args.output_topic,
        feedback_topic=args.feedback_topic,
        idle_flush_seconds=args.idle_flush_seconds,
        max_batch_seconds=args.max_batch_seconds,
    )
    print(
        json.dumps(
            {
                "input_topic": args.input_topic,
                "feedback_topic": args.feedback_topic,
                "output_topic": args.output_topic,
                "group_id": args.group_id,
            },
            sort_keys=True,
        ),
        flush=True,
    )
    engine.run(poll_timeout=args.poll_timeout)
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    config = _config(args)
    report = run_benchmark(args.train_csv, args.test_csv, config, _reasoning(args, config))
    directory = write_benchmark_report(report, args.output_dir)
    print(
        json.dumps(
            {
                "run_id": report["run_id"],
                "detections": report["detections"],
                "output": str(directory),
            },
            sort_keys=True,
        )
    )
    return 0


def cmd_generate_rule(args: argparse.Namespace) -> int:
    config = _config(args)
    generated = generate_ocpp_heartbeat_rule(args.target, args.catalogue)
    workdir = Path(args.output_dir)
    compile_log = "compile not requested"
    scores = {"compile": False, "fixture": None}
    if args.compile:
        compiler = DockerMMTCompiler(args.compiler_image)
        ok, compile_log, _ = compiler.compile(generated.xml, workdir, stem=generated.rule_id)
        scores["compile"] = ok
    with (
        gzip.open(args.test_csv, "rt", encoding="utf-8-sig", newline="")
        if str(args.test_csv).endswith(".gz")
        else open(args.test_csv, encoding="utf-8-sig", newline="") as handle
    ):
        rows = list(csv.DictReader(handle))
    scores["fixture"] = evaluate_rule230_fixture(rows)
    message = rule_envelope(
        generated, compile_log, scores, config.event_source, datetime.now(tz=UTC)
    )
    validate_message(message, "o8-rule-proposed.schema.json")
    publisher = LocalTopicPublisher(args.output_dir)
    publisher.publish("secanod.int.rules", message)
    print(f"rule={generated.rule_id} compile={scores['compile']} output={args.output_dir}")
    return 0


def cmd_finetune_prepare(args: argparse.Namespace) -> int:
    manifest = prepare_finetune_workspace(
        train_jsonl=args.train_jsonl,
        output_dir=args.output_dir,
        base_model=args.base_model,
        epochs=args.epochs,
        llmtune_root=args.llmtune_root,
    )
    print(json.dumps(manifest, sort_keys=True))
    return 0


def cmd_finetune_run(args: argparse.Namespace) -> int:
    if args.config:
        config = Path(args.config)
        if not config.is_file():
            raise ValueError(f"llm-finetune config does not exist: {config}")
    else:
        config = write_llmtune_config(
            build_llmtune_config(
                train_jsonl=args.train_jsonl,
                output_dir=args.output_dir,
                base_model=args.base_model,
                epochs=args.epochs,
                llmtune_root=args.llmtune_root,
            ),
            args.output_dir,
        )
    result = run_llmtune(
        config_path=config, llmtune_root=args.llmtune_root, python_executable=args.llmtune_python
    )
    summary = {
        "artifacts": result["artifacts"],
        "log": result["log"],
        "output_dir": result["output_dir"],
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


def cmd_registry_register(args: argparse.Namespace) -> int:
    inference = {"model": args.inference_model} if args.inference_model else {}
    card = ModelRegistry(args.registry_dir).register(
        name=args.name,
        artifact=args.artifact,
        base_model=args.base_model,
        framework="llm-finetune",
        training_data=args.training_data,
        training_config=args.training_config,
        inference=inference,
        description=args.description,
    )
    print(
        json.dumps(
            {
                "name": card["name"],
                "version": card["version"],
                "sha256": card["artifact"]["sha256"],
            },
            sort_keys=True,
        )
    )
    return 0


def cmd_registry_list(args: argparse.Namespace) -> int:
    print(json.dumps(ModelRegistry(args.registry_dir).list(), sort_keys=True))
    return 0


def cmd_benchmark_model(args: argparse.Namespace) -> int:
    report = benchmark_registered_model(
        registry_dir=args.registry_dir,
        name=args.name,
        version=args.version,
        test_jsonl=args.test_jsonl,
        output_dir=args.output_dir,
        endpoint_url=args.endpoint_url,
        inference_model=args.inference_model,
    )
    print(
        json.dumps(
            {
                "accuracy": report["accuracy"],
                "correct": report["correct"],
                "output": report["output"],
                "run_id": report["run_id"],
                "total": report["total"],
            },
            sort_keys=True,
        )
    )
    return 0


def cmd_normalize_mmt(args: argparse.Namespace) -> int:
    events = parse_mmt_jsonl(args.input, uc=args.uc)
    for event in events:
        print(event.model_dump_json(exclude_none=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secanod-engine")
    parser.add_argument("--config", default=None, help="optional YAML profile")
    sub = parser.add_subparsers(dest="command", required=True)

    train = sub.add_parser("train", help="train T1 IsolationForest models")
    train.add_argument("--train-csv", required=True)
    train.add_argument("--model-out", required=True)
    train.set_defaults(func=cmd_train)

    detect = sub.add_parser("detect", help="run the POC detection pipeline")
    detect.add_argument("--input-csv", required=True)
    detect.add_argument("--model", required=True)
    detect.add_argument("--output-dir", required=True)
    detect.add_argument(
        "--chunk-size",
        type=int,
        default=10_000,
        help="maximum input CSV rows read per chunk (default: 10000)",
    )
    detect.add_argument(
        "--live-llm", action="store_true", help="use configured live endpoint instead of the mock"
    )
    detect.add_argument(
        "--fail-fast",
        action="store_true",
        help="abort the run on the first T2 error instead of continuing with partial results",
    )
    detect.set_defaults(func=cmd_detect)

    consume = sub.add_parser(
        "consume", help="consume MMT envelopes and publish detections through Kafka"
    )
    consume.add_argument(
        "--bootstrap-servers",
        default=os.environ.get("SECANOD_KAFKA_BOOTSTRAP_SERVERS")
        or os.environ.get("KAFKA_BOOTSTRAP_SERVERS")
        or "broker:9092",
    )
    consume.add_argument(
        "--input-topic", default=os.environ.get("SECANOD_EVENTS_TOPIC", "secanod.int.events")
    )
    consume.add_argument(
        "--feedback-topic",
        default=os.environ.get("SECANOD_FEEDBACK_TOPIC", "secanod.int.feedback"),
        help="operator feedback input topic",
    )
    consume.add_argument(
        "--output-topic",
        default=os.environ.get("SECANOD_DETECTIONS_TOPIC", "secanod.int.detections"),
    )
    consume.add_argument(
        "--group-id", default=os.environ.get("SECANOD_GROUP_ID", "secanod-llm-engine")
    )
    consume.add_argument("--idle-flush-seconds", type=float, default=1.0)
    consume.add_argument("--max-batch-seconds", type=float, default=5.0)
    consume.add_argument("--poll-timeout", type=float, default=1.0)
    consume.add_argument(
        "--live-llm", action="store_true", help="use configured live endpoint instead of the mock"
    )
    consume.set_defaults(func=cmd_consume)

    bench = sub.add_parser("benchmark", help="run the golden-set POC benchmark")
    bench.add_argument("--train-csv", required=True)
    bench.add_argument("--test-csv", required=True)
    bench.add_argument("--output-dir", required=True)
    bench.add_argument(
        "--live-llm", action="store_true", help="use configured live endpoint instead of the mock"
    )
    bench.set_defaults(func=cmd_benchmark)

    rule = sub.add_parser("generate-rule", help="generate and optionally compile the OCPP A3 rule")
    rule.add_argument("--target", default="targets/ocpp-a3-heartbeat-flood.json")
    rule.add_argument("--catalogue", default="rules/ocpp-plugin-catalogue.json")
    rule.add_argument("--test-csv", default="data/golden/v0/ocpp16-app-layer-combined-test.csv.gz")
    rule.add_argument("--output-dir", required=True)
    rule.add_argument("--compile", action="store_true")
    rule.add_argument("--compiler-image", default="secanod-llm-engine-mmt-ocpp:poc")
    rule.set_defaults(func=cmd_generate_rule)

    prep = sub.add_parser("finetune-prepare", help="prepare llm-finetune data/config artifacts")
    prep.add_argument("--train-jsonl", required=True, help="synthetic/public JSONL training file")
    prep.add_argument("--output-dir", required=True, help="fine-tuning workspace")
    prep.add_argument("--base-model", default="unsloth/gemma-3-270m-it", help="base model id")
    prep.add_argument("--epochs", type=int, default=1, help="training epochs")
    prep.add_argument("--llmtune-root", required=True, help="local llm-finetune checkout")
    prep.set_defaults(func=cmd_finetune_prepare)

    run = sub.add_parser("finetune-run", help="run the local llm-finetune trainer")
    run.add_argument("--config", help="prepared llmtune-config.yaml")
    run.add_argument("--train-jsonl", default="data/finetuning/synthetic-window-train.jsonl")
    run.add_argument("--output-dir", required=True, help="fine-tuning workspace")
    run.add_argument("--base-model", default="unsloth/gemma-3-270m-it", help="base model id")
    run.add_argument("--epochs", type=int, default=1, help="training epochs")
    run.add_argument("--llmtune-root", required=True, help="local llm-finetune checkout")
    run.add_argument("--llmtune-python", help="Python inside the llm-finetune environment")
    run.set_defaults(func=cmd_finetune_run)

    reg = sub.add_parser("registry-register", help="register a fine-tuned artifact and model card")
    reg.add_argument("--registry-dir", required=True)
    reg.add_argument("--name", required=True)
    reg.add_argument("--artifact", required=True)
    reg.add_argument("--base-model", required=True)
    reg.add_argument("--training-data", required=True)
    reg.add_argument("--training-config")
    reg.add_argument("--inference-model")
    reg.add_argument("--description", default="")
    reg.set_defaults(func=cmd_registry_register)

    listing = sub.add_parser("registry-list", help="list latest registered model versions")
    listing.add_argument("--registry-dir", required=True)
    listing.set_defaults(func=cmd_registry_list)

    model_bench = sub.add_parser("benchmark-model", help="benchmark a registered fine-tuned model")
    model_bench.add_argument("--registry-dir", required=True)
    model_bench.add_argument("--name", required=True)
    model_bench.add_argument("--version", required=True)
    model_bench.add_argument("--test-jsonl", required=True)
    model_bench.add_argument("--output-dir", required=True)
    model_bench.add_argument("--endpoint-url", default="http://127.0.0.1:11434")
    model_bench.add_argument("--inference-model")
    model_bench.set_defaults(func=cmd_benchmark_model)

    mmt = sub.add_parser("normalize-mmt", help="normalise MMT JSON-lines reports")
    mmt.add_argument("--input", required=True)
    mmt.add_argument("--uc", default="UC5")
    mmt.set_defaults(func=cmd_normalize_mmt)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (ConfigurationError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
