"""Kafka ingest worker for secanod.int.rule-alerts and, when enabled, detections."""

import logging
import random
import time

from kafka import KafkaConsumer
from kafka.errors import NoBrokersAvailable

from .api import make_store
from .config import Settings
from .contracts import parse_alert_message, parse_detection_message
from .models import ContractError
from .storage import QuestDBError, validate_alert_insert_size, validate_alert_timestamp_representable

log = logging.getLogger(__name__)

BATCH_MAX_MESSAGES = 2000
BATCH_MAX_AGE_SECONDS = 2.0
POLL_TIMEOUT_MS = 250
RETRY_BACKOFF_SECONDS = (0.5, 1.0, 2.0, 4.0, 8.0, 15.0, 30.0)


def topics_for(settings: Settings) -> list[str]:
    topics = [settings.rule_alerts_topic]
    if settings.ingest_detections:
        topics.append(settings.detections_topic)
    return topics


def connect_consumer(settings: Settings) -> KafkaConsumer:
    topics = topics_for(settings)
    while True:
        try:
            return KafkaConsumer(
                *topics,
                bootstrap_servers=settings.kafka_bootstrap_servers,
                group_id=settings.kafka_group_id,
                auto_offset_reset="earliest",
                enable_auto_commit=False,
            )
        except NoBrokersAvailable:
            log.warning("Kafka broker not ready; retrying")
            time.sleep(1)


def init_store(settings: Settings):
    store = make_store(settings)
    while True:
        try:
            store.init_schema()
            return store
        except QuestDBError as exc:
            log.warning("QuestDB not ready: %s; retrying", exc)
            time.sleep(1)


def parse_message(settings: Settings, message) -> tuple[str, object]:
    """Parse one Kafka message into a (kind, record) pair; raises ContractError when invalid."""
    if message.topic == settings.rule_alerts_topic:
        alert = parse_alert_message(
            message.value, default_uc=settings.uc, default_data_class=settings.data_class
        )
        validate_alert_insert_size(alert)
        # Contract-valid symbols may carry control characters; storage routes
        # those alerts through SQL fallback instead of dropping them. Only a
        # timestamp no QuestDB write interface can store remains invalid here.
        validate_alert_timestamp_representable(alert)
        return "alert", alert
    if message.topic == settings.detections_topic:
        return "detection", parse_detection_message(message.value, default_data_class=settings.data_class)
    raise ContractError(f"unsupported topic {message.topic}")


def write_batch(store, batch: list[tuple[str, object]]) -> tuple[int, int]:
    """Write one parsed batch; return (written, duplicates).

    Alert records go through the batched multi-row insert; detections keep the
    per-record idempotent path (detection floods are far smaller than alerts).
    """
    alerts = [record for kind, record in batch if kind == "alert"]
    written, duplicates = store.insert_alerts_batch(alerts) if alerts else (0, 0)
    for kind, record in batch:
        if kind == "detection":
            if store.insert_detection_if_absent(record):
                written += 1
            else:
                duplicates += 1
    return written, duplicates


def retry_delay(attempt: int) -> float:
    """Exponential backoff with jitter, capped so retrying stays bounded."""
    base = RETRY_BACKOFF_SECONDS[min(attempt, len(RETRY_BACKOFF_SECONDS) - 1)]
    return round(base * (0.5 + random.random() * 0.5), 3)


def flush(consumer, store, batch: list[tuple[str, object]]) -> tuple[int, int]:
    """Write the pending batch, backing off on transient QuestDB failures.

    Returns (written, duplicates). Offsets stay uncommitted until the write
    succeeds, so a transient QuestDB outage slows ingestion instead of
    coupling the write path into API failures. Retries are bounded per
    attempt by the 30 s cap; the consumer keeps its position and no message
    is dropped on a DB error.
    """
    if not batch:
        return 0, 0
    attempt = 0
    while True:
        try:
            written, duplicates = write_batch(store, batch)
        except QuestDBError as exc:
            delay = retry_delay(attempt)
            attempt += 1
            log.error("store write failed (attempt %d); retrying in %.1fs: %s", attempt, delay, exc)
            time.sleep(delay)
            continue
        log.info("batch written=%d duplicates=%d size=%d", written, duplicates, len(batch))
        consumer.commit()
        return written, duplicates


def run(settings: Settings) -> None:
    store = init_store(settings)
    consumer = connect_consumer(settings)
    log.info("consuming %s", ", ".join(topics_for(settings)))
    inserted = 0
    duplicates = 0
    invalid = 0
    batch: list[tuple[str, object]] = []
    batch_started = time.monotonic()
    try:
        # Bounded poll instead of a blocking iterator: the batch-age bound
        # must fire even when the topic goes idle mid-batch, otherwise a
        # partially filled batch stalls in memory until the next message
        # (issue #31). The real consumer never sets `done`; the loop then
        # runs until a signal. Tests use a fake that sets `done`.
        while not getattr(consumer, "done", False):
            if batch and (
                len(batch) >= BATCH_MAX_MESSAGES or time.monotonic() - batch_started >= BATCH_MAX_AGE_SECONDS
            ):
                written, duplicated = flush(consumer, store, batch)
                inserted += written
                duplicates += duplicated
                batch = []
                batch_started = time.monotonic()
                continue
            capacity = max(1, BATCH_MAX_MESSAGES - len(batch))
            for _, messages in consumer.poll(timeout_ms=POLL_TIMEOUT_MS, max_records=capacity).items():
                for message in messages:
                    try:
                        parsed = parse_message(settings, message)
                    except ContractError as exc:
                        log.warning("dropping invalid message on %s: %s", message.topic, exc)
                        invalid += 1
                        continue
                    batch.append(parsed)
            if batch and (
                len(batch) >= BATCH_MAX_MESSAGES or time.monotonic() - batch_started >= BATCH_MAX_AGE_SECONDS
            ):
                written, duplicated = flush(consumer, store, batch)
                inserted += written
                duplicates += duplicated
                batch = []
                batch_started = time.monotonic()
        written, duplicated = flush(consumer, store, batch)
        inserted += written
        duplicates += duplicated
        batch = []
        log.info("ingest summary inserted=%d duplicates=%d invalid=%d", inserted, duplicates, invalid)
    except KeyboardInterrupt:
        log.info("stopping ingest worker")
    finally:
        if batch:
            flush(consumer, store, batch)
        consumer.close()
        store.close()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    run(Settings.from_env())
