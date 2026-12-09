from __future__ import annotations

import json
import threading
from collections import defaultdict
from typing import Any, Protocol


class Publisher(Protocol):
    def publish(self, topic: str, message: dict[str, Any], key: str | None = None) -> None: ...


class InMemoryBus:
    def __init__(self):
        self._messages: dict[str, list[tuple[str | None, dict[str, Any]]]] = defaultdict(list)
        self._lock = threading.Lock()

    def publish(self, topic: str, message: dict[str, Any], key: str | None = None) -> None:
        with self._lock:
            self._messages[topic].append((key, message))

    def messages(self, topic: str) -> list[dict[str, Any]]:
        with self._lock:
            return [message for _, message in self._messages.get(topic, [])]

    def clear(self) -> None:
        with self._lock:
            self._messages.clear()


class KafkaPublishError(RuntimeError):
    pass


class KafkaPublisher:
    def __init__(self, bootstrap_servers: str):
        from confluent_kafka import Producer

        self._producer = Producer({"bootstrap.servers": bootstrap_servers})
        self._delivery_errors: dict[int, str] = {}
        self._delivery_sequence = 0
        self._delivery_lock = threading.Lock()
        self._thread_state = threading.local()

    def _on_delivery(self, err: Any, message: Any, token: int) -> None:
        del message
        if err is not None:
            with self._delivery_lock:
                self._delivery_errors[token] = str(err)

    def _raise_delivery_errors(self, token: int | None = None) -> None:
        with self._delivery_lock:
            if token is not None:
                error = self._delivery_errors.pop(token, None)
                errors = [error] if error is not None else []
            else:
                errors = list(self._delivery_errors.values())
                self._delivery_errors.clear()
        if errors:
            raise KafkaPublishError(f"Kafka delivery failed: {'; '.join(errors)}")

    def publish(self, topic: str, message: dict[str, Any], key: str | None = None) -> None:
        with self._delivery_lock:
            self._delivery_sequence += 1
            token = self._delivery_sequence
        self._thread_state.delivery_token = token

        def on_delivery(err: Any, delivery_message: Any, delivery_token: int = token) -> None:
            self._on_delivery(err, delivery_message, delivery_token)

        self._producer.produce(
            topic,
            key=key,
            value=json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
            on_delivery=on_delivery,
        )
        self._producer.poll(0)
        self._raise_delivery_errors(token)

    def _flush_producer(self, timeout: float | None) -> int:
        if timeout is None:
            remaining = self._producer.flush()
        else:
            remaining = self._producer.flush(timeout)
        self._producer.poll(0)
        return remaining

    def flush(self, timeout: float | None = None) -> None:
        remaining = self._flush_producer(timeout)
        self._raise_delivery_errors()
        if remaining:
            raise KafkaPublishError(f"Kafka producer flush left {remaining} message(s) undelivered")

    def confirm_delivery(self) -> None:
        """Wait until this thread's latest publication is acknowledged or permanently fails."""
        token = getattr(self._thread_state, "delivery_token", None)
        remaining = self._flush_producer(None)
        self._raise_delivery_errors(token)
        if remaining:
            raise KafkaPublishError(f"Kafka producer flush left {remaining} message(s) undelivered")
