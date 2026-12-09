"""Replay JSON/JSONL fixture messages onto a secAnoD internal Kafka topic."""

import argparse
import json
import logging
from pathlib import Path
from typing import Any

from kafka import KafkaProducer

from .config import Settings

log = logging.getLogger(__name__)


def load_messages(path: str | Path) -> list[dict[str, Any]]:
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        if not isinstance(data, list):
            raise ValueError("fixture JSON must be an array")
        return data
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def replay(path: str | Path, bootstrap_servers: str, topic: str) -> int:
    messages = load_messages(path)
    producer = KafkaProducer(
        bootstrap_servers=bootstrap_servers,
        acks="all",
        value_serializer=lambda value: json.dumps(value, separators=(",", ":")).encode("utf-8"),
    )
    try:
        for message in messages:
            producer.send(topic, message)
        producer.flush()
    finally:
        producer.close()
    return len(messages)


def main() -> None:
    settings = Settings.from_env()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", help="JSON array or JSONL fixture file")
    parser.add_argument("--topic", default=settings.rule_alerts_topic)
    parser.add_argument("--bootstrap-servers", default=settings.kafka_bootstrap_servers)
    args = parser.parse_args()
    count = replay(args.fixture, args.bootstrap_servers, args.topic)
    print(f"replayed {count} messages to {args.topic}")
