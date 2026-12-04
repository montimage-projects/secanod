from __future__ import annotations

import json
import subprocess
import time
import uuid
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from confluent_kafka import Consumer, KafkaError, TopicPartition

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


def rule_alert_manifest() -> dict[str, Any]:
    result = subprocess.run(
        ["docker", "exec", "secanod-int-rule-alert-fixtures", "cat", "/work/rule-alerts-manifest.json"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"rule-alert replay manifest is not available yet: {result.stderr.strip()}")
    return json.loads(result.stdout)


@pytest.fixture(scope="session")
def client() -> httpx.Client:
    with httpx.Client(timeout=5.0) as client:
        yield client


@pytest.fixture(scope="session")
def replay() -> dict[str, Any]:
    def ready() -> bool:
        try:
            return int(rule_alert_manifest().get("produced", 0)) > 0
        except (AssertionError, json.JSONDecodeError):
            return False

    wait_until(ready, timeout=90, interval=1)
    return rule_alert_manifest()
