from __future__ import annotations

import argparse
import sys
from dataclasses import replace
from pathlib import Path

from . import __version__
from .bus import InMemoryBus
from .config import load_config
from .gateway_stub import GatewayStub
from .intake import load_inputs
from .ratings import RATING_VALUES, collect_rating, export_ratings
from .report import write_report_files
from .service import XaiService, run_kafka_service


def _config(args: argparse.Namespace):
    config = load_config(args.config)
    if getattr(args, "mode", None):
        config = replace(config, mode=args.mode)
    if getattr(args, "uc", None):
        config = replace(config, uc=args.uc)
    return config


def cmd_explain(args: argparse.Namespace) -> int:
    config = _config(args)
    bus = InMemoryBus()
    service = XaiService(config, publisher=bus)
    alerts = load_inputs(args.inputs, default_uc=config.uc)
    reports = service.process_alerts(alerts)
    for report in reports:
        json_path, html_path = write_report_files(report, args.out)
        print(f"{report['payload']['alertRef']} -> {json_path} / {html_path}")
    print(f"published {len(reports)} reports on {config.kafka.xai_topic} (in-memory bus)")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    config = _config(args)
    bus = InMemoryBus()
    service = XaiService(config, publisher=bus)
    gateway = GatewayStub(bus, config.kafka.xai_topic)
    fixture_root = Path(args.fixture_dir)
    attack_dirs = [path for path in sorted(fixture_root.iterdir()) if path.is_dir()]
    total = 0
    for attack_dir in attack_dirs:
        alerts = load_inputs([attack_dir], default_uc=config.uc)
        reports = service.process_alerts(alerts)
        for alert, report in zip(alerts, reports, strict=True):
            json_path, html_path = write_report_files(report, Path(args.out) / attack_dir.name)
            lookup = gateway.get_xai_by_alert_id(alert.alert_id)
            status = "visible-by-alert-id" if lookup is not None else "not-visible"
            cause = report["payload"]["rootCause"]["label"]
            print(
                f"{attack_dir.name}: {alert.alert_id} -> {report['payload']['reportId']}; "
                f"{json_path}; {html_path} ({cause}, {status})"
            )
            total += 1
    print(
        f"demo complete: {total} reports published on {config.kafka.xai_topic}; gateway stub resolves them by alert id"
    )
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    config = _config(args)
    if not config.kafka.bootstrap_servers:
        raise SystemExit("XAI_KAFKA_BOOTSTRAP_SERVERS or kafka.bootstrap_servers is required for serve")
    run_kafka_service(config)
    return 0


def cmd_rate(args: argparse.Namespace) -> int:
    record, duplicate = collect_rating(
        args.report,
        args.store,
        operator_id=args.operator_id,
        rating=args.rating,
        comment=args.comment,
    )
    if duplicate:
        print(f"rating {record['ratingId']} already collected for {record['reportId']} in {args.store}")
    else:
        print(f"collected rating {record['ratingId']} for {record['reportId']} in {args.store}")
    return 0


def cmd_export_ratings(args: argparse.Namespace) -> int:
    count = export_ratings(args.store, args.out, args.format)
    print(f"exported {count} ratings to {args.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secanod-xai", description="secAnoD XAI Module POC")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    explain = subparsers.add_parser(
        "explain", help="explain STIX rule alerts or O5 detections from JSON fixture files"
    )
    explain.add_argument("inputs", nargs="+", help="JSON files or directories containing JSON inputs")
    explain.add_argument("--out", default="out", help="directory for JSON/HTML reports")
    explain.add_argument("--mode", choices=["template", "llm"], default=None)
    explain.add_argument("--uc", default=None)
    explain.add_argument("--config", default=None)
    explain.set_defaults(func=cmd_explain)

    demo = subparsers.add_parser(
        "demo", help="run the D1-inspired fixture demo through the in-memory bus and gateway stub"
    )
    demo.add_argument("--fixture-dir", default="tests/fixtures/d1")
    demo.add_argument("--out", default="demo-out")
    demo.add_argument("--mode", choices=["template", "llm"], default=None)
    demo.add_argument("--uc", default=None)
    demo.add_argument("--config", default=None)
    demo.set_defaults(func=cmd_demo)

    serve = subparsers.add_parser(
        "serve", help="consume the secanod.int input topics from Kafka and publish secanod.int.xai"
    )
    serve.add_argument("--mode", choices=["template", "llm"], default=None)
    serve.add_argument("--uc", default=None)
    serve.add_argument("--config", default=None)
    serve.set_defaults(func=cmd_serve)

    rate = subparsers.add_parser("rate", help="collect an operator rating for an XAI report")
    rate.add_argument("report", help="path to the XAI report JSON being rated")
    rate.add_argument("--operator-id", required=True, help="opaque operator identifier to record")
    rate.add_argument(
        "--rating",
        required=True,
        choices=sorted(RATING_VALUES),
        help="whether the report is sufficient to act on",
    )
    rate.add_argument("--comment", default="", help="optional free-text operator feedback")
    rate.add_argument("--store", required=True, help="JSONL file where ratings are collected")
    rate.set_defaults(func=cmd_rate)

    export = subparsers.add_parser("export-ratings", help="export collected operator ratings")
    export.add_argument("--store", required=True, help="JSONL rating store to export")
    export.add_argument("--out", required=True, help="export file to write")
    export.add_argument("--format", choices=["csv", "json"], default="csv", help="export format")
    export.set_defaults(func=cmd_export_ratings)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"secanod-xai: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
