"""Kafka relays for mmt-security rule alerts and LLM Engine detections."""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from collections.abc import Awaitable

from secanod_api_gateway.config import GatewayConfig
from secanod_api_gateway.detections import DetectionCache, DetectionContractError, parse_detection
from secanod_api_gateway.kafka import create_consumer, create_producer
from secanod_api_gateway.stix import StixContractError, apply_gateway_rules

logger = logging.getLogger(__name__)


class InflightWindow:
    """Bounded, ordered window of producer completions owned by one relay session."""

    def __init__(self, max_messages: int, max_bytes: int):
        self.max_messages = max_messages
        self.max_bytes = max_bytes
        self.entries: deque[tuple[Awaitable[object], int]] = deque()
        self.bytes_inflight = 0

    async def send(self, producer, topic: str, value: bytes) -> None:
        size = len(value)
        while self.entries and (
            len(self.entries) >= self.max_messages or self.bytes_inflight + size > self.max_bytes
        ):
            await self.complete_oldest()
        completion = await producer.send(topic, value)
        self.entries.append((completion, size))
        self.bytes_inflight += size

    async def complete_oldest(self) -> None:
        completion, size = self.entries.popleft()
        self.bytes_inflight -= size
        await completion

    async def flush(self, *, suppress_errors: bool = False) -> None:
        first_error = None
        while self.entries:
            try:
                await self.complete_oldest()
            except Exception as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None and not suppress_errors:
            raise first_error


class RuleAlertRelay:
    def __init__(self, config: GatewayConfig, detections: DetectionCache | None = None):
        self.config = config
        self.detections = detections
        self.stopped = asyncio.Event()

    async def stop(self) -> None:
        self.stopped.set()

    async def run(self) -> None:
        while not self.stopped.is_set():
            consumer = None
            producer = None
            try:
                consumer = create_consumer(
                    self.config,
                    self.config.sources.rule_alerts.topic,
                    f"{self.config.kafka.group_id}-relay",
                    enable_auto_commit=False,
                )
                producer = create_producer(self.config)
                await consumer.start()
                await producer.start()
                logger.info(
                    "relay started: %s -> %s",
                    self.config.sources.rule_alerts.topic,
                    self.config.alerts_topic,
                )
                window = InflightWindow(
                    self.config.kafka.producer_max_inflight_messages,
                    self.config.kafka.producer_max_inflight_bytes,
                )
                try:
                    while not self.stopped.is_set():
                        batches = await consumer.getmany(
                            timeout_ms=1000,
                            max_records=self.config.kafka.consumer_max_poll_records,
                        )
                        if not batches:
                            continue
                        for messages in batches.values():
                            for message in messages:
                                if self.stopped.is_set():
                                    break
                                try:
                                    outbound = apply_gateway_rules(
                                        message.value, self.config, self.detections
                                    )
                                except StixContractError as exc:
                                    logger.warning("dropping malformed rule alert: %s", exc)
                                    continue
                                if outbound is not None:
                                    await window.send(producer, self.config.alerts_topic, outbound)
                            if self.stopped.is_set():
                                break
                        if self.stopped.is_set():
                            break
                        await window.flush()
                        await consumer.commit()
                except Exception:
                    await window.flush(suppress_errors=True)
                    raise
            except asyncio.CancelledError:
                raise
            except Exception:
                if not self.stopped.is_set():
                    logger.exception("relay error; retrying")
                    try:
                        await asyncio.wait_for(self.stopped.wait(), timeout=1.0)
                    except TimeoutError:
                        pass
            finally:
                if consumer is not None:
                    try:
                        await consumer.stop()
                    except Exception:
                        logger.debug("consumer close failed", exc_info=True)
                if producer is not None:
                    try:
                        await producer.stop()
                    except Exception:
                        logger.debug("producer close failed", exc_info=True)


class DetectionRelay:
    """Consume LLM Engine detections into the shared correlation cache."""

    def __init__(self, config: GatewayConfig, detections: DetectionCache):
        self.config = config
        self.detections = detections
        self.stopped = asyncio.Event()

    async def stop(self) -> None:
        self.stopped.set()

    async def run(self) -> None:
        while not self.stopped.is_set():
            consumer = None
            try:
                # The detection cache is a rebuildable broadcast cache, not a work queue:
                # consuming without a group means replicas or per-UC gateways each read every
                # partition instead of partitioning the stream, and committing nothing means a
                # restart re-reads from the earliest offset and rebuilds the full cache instead
                # of resuming empty after the last committed offset.
                consumer = create_consumer(
                    self.config,
                    self.config.sources.detections.topic,
                    None,
                    enable_auto_commit=False,
                )
                await consumer.start()
                logger.info("detection source started: %s", self.config.sources.detections.topic)
                async for message in consumer:
                    if self.stopped.is_set():
                        break
                    try:
                        detection = parse_detection(message.value)
                    except DetectionContractError as exc:
                        logger.warning("dropping malformed detection: %s", exc)
                        continue
                    self.detections.add(detection)
            except asyncio.CancelledError:
                raise
            except Exception:
                if not self.stopped.is_set():
                    logger.exception("detection source error; retrying")
                    try:
                        await asyncio.wait_for(self.stopped.wait(), timeout=1.0)
                    except TimeoutError:
                        pass
            finally:
                if consumer is not None:
                    try:
                        await consumer.stop()
                    except Exception:
                        logger.debug("consumer close failed", exc_info=True)
