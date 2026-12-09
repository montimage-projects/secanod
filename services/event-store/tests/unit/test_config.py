import pytest

from secanod_event_store.config import Settings, _bool
from secanod_event_store.retention import parse_retention_policy


@pytest.mark.parametrize("value", ["1", "true", " TRUE ", "yes", "on"])
def test_bool_truthy_values(value):
    assert _bool(value, default=False) is True


@pytest.mark.parametrize("value", ["0", "false", "no", "", "maybe"])
def test_bool_other_values_are_false(value):
    assert _bool(value, default=True) is False


def test_bool_missing_uses_default():
    assert _bool(None, default=True) is True
    assert _bool(None, default=False) is False


def test_from_env_defaults(monkeypatch):
    for name in (
        "QUESTDB_URL",
        "KAFKA_BOOTSTRAP_SERVERS",
        "KAFKA_GROUP_ID",
        "RULE_ALERTS_TOPIC",
        "DETECTIONS_TOPIC",
        "INGEST_DETECTIONS",
        "SECANOD_UC",
        "SECANOD_DATA_CLASS",
        "SECANOD_SCHEMA_FILE",
        "QUESTDB_TIMEOUT_SECONDS",
        "SECANOD_RETENTION_POLICY",
        "SECANOD_RETENTION_SWEEP_INTERVAL_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    assert Settings.from_env() == Settings()


def test_from_env_reads_every_variable(monkeypatch):
    env = {
        "QUESTDB_URL": "http://questdb:9000",
        "KAFKA_BOOTSTRAP_SERVERS": "broker:9092",
        "KAFKA_GROUP_ID": "group",
        "RULE_ALERTS_TOPIC": "alerts",
        "DETECTIONS_TOPIC": "detections",
        "INGEST_DETECTIONS": "true",
        "SECANOD_UC": "UC3",
        "SECANOD_DATA_CLASS": "public",
        "SECANOD_SCHEMA_FILE": "/app/schemas/tables.sql",
        "QUESTDB_TIMEOUT_SECONDS": "2.5",
        "SECANOD_RETENTION_POLICY": '[{"uc":"UC1","dataClass":"internal","ttlSeconds":60}]',
        "SECANOD_RETENTION_SWEEP_INTERVAL_SECONDS": "12.5",
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert Settings.from_env() == Settings(
        questdb_url="http://questdb:9000",
        kafka_bootstrap_servers="broker:9092",
        kafka_group_id="group",
        rule_alerts_topic="alerts",
        detections_topic="detections",
        ingest_detections=True,
        uc="UC3",
        data_class="public",
        schema_file="/app/schemas/tables.sql",
        request_timeout_seconds=2.5,
        retention_policy=parse_retention_policy('[{"uc":"UC1","dataClass":"internal","ttlSeconds":60}]'),
        retention_sweep_interval_seconds=12.5,
    )
