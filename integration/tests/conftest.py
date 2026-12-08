from __future__ import annotations

import csv
import json
import os
import subprocess
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from confluent_kafka import Consumer, KafkaError, TopicPartition
from jsonschema import FormatChecker, validators
from stix2validator import ValidationOptions, validate_instance

GATEWAY_URL = "http://127.0.0.1:19030"
EVENT_STORE_URL = "http://127.0.0.1:19020"
KAFKA_BOOTSTRAP = "127.0.0.1:19092"
UC = "UC5"
RULE_ALERTS_TOPIC = "secanod.int.rule-alerts"
EVENTS_TOPIC = "secanod.int.events"
DETECTIONS_TOPIC = "secanod.int.detections"
XAI_TOPIC = "secanod.int.xai"
FEEDBACK_TOPIC = "secanod.int.feedback"
OUTBOUND_ALERTS_TOPIC = f"{UC}.SECANOD.alerts"


def wait_until(check: Callable[[], bool], timeout: float = 30.0, interval: float = 0.5) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(interval)
    raise AssertionError(f"condition was not met within {timeout:.1f}s")


def kafka_messages(topic: str, timeout: float = 4.0) -> list[dict[str, Any]]:
    consumer = Consumer(
        {
            "bootstrap.servers": KAFKA_BOOTSTRAP,
            "group.id": f"secanod-int-test-{uuid.uuid4()}",
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
            "session.timeout.ms": 6000,
        }
    )
    messages: list[dict[str, Any]] = []
    deadline = time.monotonic() + timeout
    try:
        metadata = consumer.list_topics(timeout=5)
        topic_metadata = metadata.topics.get(topic)
        if topic_metadata is None or topic_metadata.error is not None:
            return []
        consumer.assign([TopicPartition(topic, partition) for partition in topic_metadata.partitions])
        while time.monotonic() < deadline:
            message = consumer.poll(0.5)
            if message is None:
                continue
            if message.error():
                if message.error().code() in {
                    KafkaError.UNKNOWN_TOPIC_OR_PART,
                    KafkaError.LEADER_NOT_AVAILABLE,
                }:
                    continue
                raise AssertionError(f"Kafka error on {topic}: {message.error()}")
            try:
                messages.append(json.loads(message.value().decode("utf-8")))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise AssertionError(f"non-JSON message on {topic}: {exc}") from exc
    finally:
        consumer.close()
    return messages


def container_state(name: str) -> dict[str, Any]:
    result = subprocess.run(
        ["docker", "inspect", name, "--format", "{{json .State}}"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"container {name} is not inspectable: {result.stderr.strip()}")
    return json.loads(result.stdout)


def container_restart_count(name: str) -> int:
    result = subprocess.run(
        ["docker", "inspect", name, "--format", "{{.RestartCount}}"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"container {name} is not inspectable: {result.stderr.strip()}")
    return int(result.stdout.strip())


def container_logs(name: str, tail: int = 80) -> str:
    result = subprocess.run(
        ["docker", "logs", "--tail", str(tail), name],
        check=False,
        capture_output=True,
        text=True,
    )
    return (result.stdout + result.stderr).strip()


def wait_container_success(name: str, timeout: float = 90) -> None:
    def exited() -> bool:
        return str(container_state(name).get("Status")) in {"exited", "dead"}

    wait_until(exited, timeout=timeout, interval=1)
    state = container_state(name)
    if int(state.get("ExitCode", -1)) != 0:
        raise AssertionError(
            f"container {name} exited with {state.get('ExitCode')}: {container_logs(name)}"
        )


def docker_exec_text(container: str, command: list[str]) -> str:
    result = subprocess.run(
        ["docker", "exec", container, *command],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"command is not available in {container}: {result.stderr.strip()}")
    return result.stdout


def docker_exec_json(container: str, path: str) -> dict[str, Any]:
    return json.loads(docker_exec_text(container, ["cat", path]))


def bundle_rule_id(bundle: dict[str, Any]) -> str:
    for obj in bundle.get("objects", []):
        if not isinstance(obj, dict) or obj.get("type") != "x-attack-type":
            continue
        for ref in obj.get("external_references", []):
            if isinstance(ref, dict) and ref.get("source_name") == "mmt-security":
                return str(ref.get("external_id"))
    raise AssertionError(f"STIX bundle {bundle.get('id')} has no mmt-security rule id")


def validate_probe_stix(bundle: dict[str, Any]) -> None:
    result = validate_instance(bundle, ValidationOptions(version="2.1"))
    assert result.is_valid, f"probe emitted invalid STIX 2.1 bundle {bundle.get('id')}: {result.errors}"
    priority = (
        next(obj for obj in bundle["objects"] if obj.get("type") == "x-attack-type")
        .get("extensions", {})
        .get("x-attack-type-ext", {})
        .get("priority")
    )
    assert priority in {"critical", "high", "medium", "low"}


def component_schema(component: str, name: str) -> dict[str, Any]:
    configured = Path(os.environ.get("SECANOD_SRC", "../../int-src"))
    if not configured.is_absolute():
        configured = (Path(__file__).parents[1] / configured).resolve()
    path = configured / component / "schemas" / name
    return json.loads(path.read_text(encoding="utf-8"))


def engine_schema(name: str) -> dict[str, Any]:
    return component_schema("secanod-llm-engine", name)


def validate_documented_input_event(message: dict[str, Any]) -> None:
    schema = engine_schema("envelope.schema.json")
    validator_class = validators.validator_for(schema)
    validator_class(schema, format_checker=FormatChecker()).validate(message)
    payload = message.get("payload", {})
    assert set(payload) == {"report"}, "the Engine input carries only the raw MMT report"
    report = payload["report"]
    if isinstance(report, str):
        assert "\r" not in report and "\n" not in report, "a CSV payload.report is one complete line"
        try:
            report = next(csv.reader([report], strict=True))
        except csv.Error as exc:
            raise AssertionError(f"CSV payload.report is malformed: {exc}") from exc
    assert isinstance(report, list) and len(report) >= 4
    report_type = int(report[0])
    if report_type == 100:
        assert len(report) >= 26, "session report id 100 must expose the documented indices"
        assert isinstance(report[19], str) and isinstance(report[20], str)
        assert isinstance(float(report[8]), float) and isinstance(float(report[9]), float)
        assert isinstance(float(report[24]), float) and isinstance(float(report[25]), float)
    elif report_type == 1000:
        assert len(report) >= 6, "event report id 1000 must expose the documented indices"
        assert isinstance(report[4], str) and isinstance(report[5], str)
        if report[4] == "ip-event":
            assert len(report) >= 9, "ip-event reports must expose the documented attributes"
    else:
        raise AssertionError(f"Engine input used unsupported MMT report id {report_type}")


def validate_documented_output_event(message: dict[str, Any]) -> None:
    schemas = {
        "AnomalyClassified": "o5-anomaly-classified.schema.json",
        "AptCampaignDetected": "o6-apt-campaign-detected.schema.json",
        "IncidentPredicted": "o7-incident-predicted.schema.json",
    }
    event_type = message.get("eventType")
    assert event_type in schemas, f"unsupported Engine detection eventType {event_type!r}"
    schema = engine_schema(schemas[event_type])
    validator_class = validators.validator_for(schema)
    validator_class(schema, format_checker=FormatChecker()).validate(message)


def validate_documented_xai_report(message: dict[str, Any]) -> None:
    schema = component_schema("secanod-xai", "xai-report-o3.schema.json")
    validator_class = validators.validator_for(schema)
    validator_class(schema, format_checker=FormatChecker()).validate(message)


@pytest.fixture(scope="session")
def client() -> httpx.Client:
    with httpx.Client(timeout=5.0) as client:
        yield client


@pytest.fixture(scope="session")
def probe_alerts() -> list[dict[str, Any]]:
    wait_container_success("secanod-int-mmt-stix", timeout=120)

    def published() -> bool:
        return bool(kafka_messages(RULE_ALERTS_TOPIC, timeout=0.8))

    wait_until(published, timeout=30)
    bundles = kafka_messages(RULE_ALERTS_TOPIC)
    assert bundles, "mmt-probe exited successfully but published no STIX alert"
    for bundle in bundles:
        assert bundle.get("type") == "bundle" and str(bundle.get("id", "")).startswith("bundle--")
        validate_probe_stix(bundle)
    return bundles


INPUT_PRODUCERS = (
    ("probe-files", "secanod-int-probe-events", "/work/probe-events-manifest.json"),
    ("synthetic", "secanod-int-synthetic-events", "/work/synthetic-events-manifest.json"),
)


def container_exists(name: str) -> bool:
    result = subprocess.run(
        ["docker", "inspect", name, "--format", "{{json .State}}"],
        check=False,
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


def available_input_manifest() -> tuple[str, dict[str, Any]] | None:
    for mode, container, path in INPUT_PRODUCERS:
        if not container_exists(container):
            continue
        try:
            manifest = docker_exec_json(container, path)
        except (AssertionError, json.JSONDecodeError):
            continue
        if int(manifest.get("produced", 0)) > 0:
            return mode, manifest
    return None


@pytest.fixture(scope="session")
def engine_input() -> dict[str, Any]:
    deadline = time.monotonic() + 90
    available: tuple[str, dict[str, Any]] | None = None
    while time.monotonic() < deadline:
        available = available_input_manifest()
        if available is not None:
            break
        time.sleep(1)
    if available is None:
        raise AssertionError("neither the probe-events nor synthetic-events producer wrote a manifest")
    mode, manifest = available
    expected = int(manifest["produced"])
    expected_ids = {str(item) for item in manifest.get("eventIds", [])}
    if len(expected_ids) != expected:
        raise AssertionError(f"{mode} manifest does not contain one unique eventId per produced report")

    def current_replay_events() -> list[dict[str, Any]]:
        return [
            message
            for message in kafka_messages(EVENTS_TOPIC, timeout=0.8)
            if str(message.get("eventId")) in expected_ids
        ]

    def published() -> bool:
        return len(current_replay_events()) == expected

    wait_until(published, timeout=30)
    events = current_replay_events()
    assert len(events) == expected
    assert {str(event.get("eventId")) for event in events} == expected_ids
    for event in events:
        validate_documented_input_event(event)
    return {"mode": mode, "manifest": manifest, "events": events}
