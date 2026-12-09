"""Kafka client factories."""

from __future__ import annotations

import ssl
from typing import Any

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

from secanod_api_gateway.config import GatewayConfig


def _common_kwargs(config: GatewayConfig) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "bootstrap_servers": config.kafka.bootstrap,
        "client_id": config.kafka.client_id,
    }
    if config.kafka.security == "tls":
        context = ssl.create_default_context(cafile=config.kafka.tls_ca_file)
        if config.kafka.tls_cert_file and config.kafka.tls_key_file:
            context.load_cert_chain(config.kafka.tls_cert_file, config.kafka.tls_key_file)
        kwargs["security_protocol"] = "SSL"
        kwargs["ssl_context"] = context
    else:
        kwargs["security_protocol"] = "PLAINTEXT"
    return kwargs


def create_producer(config: GatewayConfig) -> AIOKafkaProducer:
    kafka = config.kafka
    return AIOKafkaProducer(
        **_common_kwargs(config),
        enable_idempotence=True,
        max_batch_size=kafka.producer_max_batch_size,
        linger_ms=kafka.producer_linger_ms,
        max_request_size=kafka.producer_max_request_size,
    )


def create_consumer(
    config: GatewayConfig, topic: str, group_id: str | None, *, enable_auto_commit: bool = True
) -> AIOKafkaConsumer:
    return AIOKafkaConsumer(
        topic,
        **_common_kwargs(config),
        group_id=group_id,
        auto_offset_reset="earliest",
        enable_auto_commit=enable_auto_commit,
        fetch_max_bytes=config.kafka.consumer_fetch_max_bytes,
        max_partition_fetch_bytes=config.kafka.consumer_max_partition_fetch_bytes,
        max_poll_records=config.kafka.consumer_max_poll_records,
    )
