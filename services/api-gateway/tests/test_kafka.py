from __future__ import annotations

import ssl
from types import SimpleNamespace

from secanod_api_gateway import kafka as kafka_module
from secanod_api_gateway.kafka import _common_kwargs, create_consumer, create_producer
from tests.conftest import make_config


class Recorder:
    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs


class FakeSslContext:
    def __init__(self, cafile):
        self.cafile = cafile
        self.cert_chain = None

    def load_cert_chain(self, certfile, keyfile):
        self.cert_chain = (certfile, keyfile)


def fake_ssl(monkeypatch) -> list[FakeSslContext]:
    contexts: list[FakeSslContext] = []

    def create_default_context(cafile=None):
        context = FakeSslContext(cafile)
        contexts.append(context)
        return context

    monkeypatch.setattr(kafka_module, "ssl", SimpleNamespace(create_default_context=create_default_context))
    return contexts


def test_plaintext_kafka_kwargs_have_no_ssl_context():
    assert _common_kwargs(make_config()) == {
        "bootstrap_servers": "broker:9092",
        "client_id": "secanod-api-gateway",
        "security_protocol": "PLAINTEXT",
    }


def test_tls_without_files_uses_default_trust_store():
    kwargs = _common_kwargs(make_config(kafka={"security": "tls"}))
    assert kwargs["security_protocol"] == "SSL"
    assert isinstance(kwargs["ssl_context"], ssl.SSLContext)


def test_tls_with_ca_cert_and_key_loads_client_certificate(monkeypatch):
    contexts = fake_ssl(monkeypatch)
    config = make_config(
        kafka={
            "security": "tls",
            "tls_ca_file": "/etc/kafka/ca.pem",
            "tls_cert_file": "/etc/kafka/client.pem",
            "tls_key_file": "/etc/kafka/client.key",
        }
    )

    kwargs = _common_kwargs(config)

    [context] = contexts
    assert kwargs["security_protocol"] == "SSL"
    assert kwargs["ssl_context"] is context
    assert context.cafile == "/etc/kafka/ca.pem"
    assert context.cert_chain == ("/etc/kafka/client.pem", "/etc/kafka/client.key")


def test_tls_cert_without_key_skips_client_certificate(monkeypatch):
    contexts = fake_ssl(monkeypatch)
    config = make_config(kafka={"security": "tls", "tls_cert_file": "/etc/kafka/client.pem"})

    _common_kwargs(config)

    assert contexts[0].cert_chain is None


def test_create_producer_enables_idempotence(monkeypatch):
    monkeypatch.setattr(kafka_module, "AIOKafkaProducer", Recorder)

    producer = create_producer(make_config(kafka={"client_id": "gw-1"}))

    assert producer.args == ()
    assert producer.kwargs == {
        "bootstrap_servers": "broker:9092",
        "client_id": "gw-1",
        "security_protocol": "PLAINTEXT",
        "enable_idempotence": True,
        "max_batch_size": 16 * 1024,
        "linger_ms": 0,
        "max_request_size": 1024 * 1024,
    }


def test_create_consumer_subscribes_topic_from_earliest_with_auto_commit(monkeypatch):
    monkeypatch.setattr(kafka_module, "AIOKafkaConsumer", Recorder)

    consumer = create_consumer(make_config(), "secanod.int.rule-alerts", "gw-relay")

    assert consumer.args == ("secanod.int.rule-alerts",)
    assert consumer.kwargs == {
        "bootstrap_servers": "broker:9092",
        "client_id": "secanod-api-gateway",
        "security_protocol": "PLAINTEXT",
        "group_id": "gw-relay",
        "auto_offset_reset": "earliest",
        "enable_auto_commit": True,
        "fetch_max_bytes": 1024 * 1024,
        "max_partition_fetch_bytes": 256 * 1024,
        "max_poll_records": 100,
    }


def test_create_clients_use_configured_flow_control_values(monkeypatch):
    monkeypatch.setattr(kafka_module, "AIOKafkaProducer", Recorder)
    monkeypatch.setattr(kafka_module, "AIOKafkaConsumer", Recorder)
    config = make_config(
        kafka={
            "consumer_fetch_max_bytes": 4096,
            "consumer_max_partition_fetch_bytes": 1024,
            "consumer_max_poll_records": 7,
            "producer_max_batch_size": 512,
            "producer_max_request_size": 2048,
            "producer_linger_ms": 3,
            "producer_max_inflight_bytes": 2048,
        }
    )

    producer = create_producer(config)
    consumer = create_consumer(config, "secanod.int.rule-alerts", "gw-relay")

    assert producer.kwargs["max_batch_size"] == 512
    assert producer.kwargs["linger_ms"] == 3
    assert producer.kwargs["max_request_size"] == 2048
    assert consumer.kwargs["fetch_max_bytes"] == 4096
    assert consumer.kwargs["max_partition_fetch_bytes"] == 1024
    assert consumer.kwargs["max_poll_records"] == 7
