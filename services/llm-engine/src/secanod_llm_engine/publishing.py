"""Publication abstractions for secanod.int topics."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Protocol


class Publisher(Protocol):
    def publish(self, topic: str, message: dict[str, Any]) -> None: ...


class LocalTopicPublisher:
    """POC topic stub: append-only JSONL files named after internal topics.

    This is deliberately named as a stub. It follows the envelope contract and
    topic names while the sibling Gateway/XAI containers and the shared broker
    are unavailable.
    """

    def __init__(self, output_dir: str | Path):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def publish(self, topic: str, message: dict[str, Any]) -> None:
        path = self.output_dir / f"{topic}.jsonl"
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(message, sort_keys=True, separators=(",", ":")) + "\n")


class KafkaPublisher:
    """Optional real Kafka publisher; requires the ``kafka`` extra."""

    def __init__(self, bootstrap_servers: str):
        try:
            from confluent_kafka import Producer
        except ImportError as exc:
            raise RuntimeError("install secanod-llm-engine[kafka] for Kafka output") from exc
        self.producer = Producer({"bootstrap.servers": bootstrap_servers})
        self.delivery_errors: list[str] = []

    def _delivered(self, error: Any, _message: Any) -> None:
        if error is not None:
            self.delivery_errors.append(str(error))

    def publish(self, topic: str, message: dict[str, Any]) -> None:
        encoded = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
        self.producer.produce(topic, encoded, callback=self._delivered)
        self.producer.poll(0)

    def flush(self) -> None:
        remaining = self.producer.flush(10)
        if self.delivery_errors:
            errors = "; ".join(self.delivery_errors)
            self.delivery_errors.clear()
            raise RuntimeError(f"Kafka delivery failed: {errors}")
        if remaining:
            raise RuntimeError(f"Kafka producer flush timed out with {remaining} queued messages")
