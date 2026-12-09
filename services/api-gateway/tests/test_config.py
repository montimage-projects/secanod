from __future__ import annotations

import hashlib

import pytest

from secanod_api_gateway.config import SourcesConfig, load_config, masked_config
from tests.conftest import base_config_dict, make_config


def write_config(tmp_path, data) -> str:
    import yaml

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return str(path)


def test_loads_yaml_and_env_overrides(tmp_path):
    path = write_config(tmp_path, base_config_dict())
    config = load_config(
        path,
        environ={
            "SECANOD_GW_UC": "UC1",
            "SECANOD_GW_KAFKA__BOOTSTRAP": "kafka.example:9093",
            "SECANOD_GW_PRIORITY_OVERRIDES": '{"20": "critical"}',
        },
    )
    assert config.uc == "UC1"
    assert config.kafka.bootstrap == "kafka.example:9093"
    assert config.alerts_topic == "UC1.SECANOD.alerts"
    assert config.priority_overrides == {"20": "critical"}


def test_invalid_config_has_clear_message(tmp_path):
    data = base_config_dict()
    data["filters"]["min_priority"] = "urgent"
    path = write_config(tmp_path, data)
    with pytest.raises(ValueError, match="invalid configuration"):
        load_config(path, environ={})


def test_include_exclude_overlap_refused(tmp_path):
    data = base_config_dict()
    data["filters"]["include_rules"] = ["20"]
    data["filters"]["exclude_rules"] = [20]
    path = write_config(tmp_path, data)
    with pytest.raises(ValueError, match="overlap"):
        load_config(path, environ={})


def test_detections_source_can_be_enabled_or_disabled(tmp_path):
    data = base_config_dict()
    data["sources"]["detections"]["enabled"] = True
    enabled = load_config(write_config(tmp_path, data), environ={})
    assert enabled.detections_enabled is True
    assert enabled.sources.enabled_names() == ["rule-alerts", "detections"]

    disabled = load_config(write_config(tmp_path, base_config_dict()), environ={})
    assert disabled.detections_enabled is False
    assert disabled.sources.enabled_names() == ["rule-alerts"]


def test_env_override_enables_detections(tmp_path):
    path = write_config(tmp_path, base_config_dict())
    config = load_config(path, environ={"SECANOD_GW_SOURCES__DETECTIONS__ENABLED": "true"})
    assert config.detections_enabled is True
    assert config.sources.detections.topic == "secanod.int.detections"


def test_unrendered_topic_refused(tmp_path):
    data = base_config_dict()
    data["output"]["alerts_topic"] = "{missing}.SECANOD.alerts"
    path = write_config(tmp_path, data)
    with pytest.raises(ValueError, match="concrete topic"):
        load_config(path, environ={})


def config_error(tmp_path, mutate) -> str:
    data = base_config_dict()
    mutate(data)
    with pytest.raises(ValueError) as excinfo:
        load_config(write_config(tmp_path, data), environ={})
    return str(excinfo.value)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d["sources"]["rule-alerts"].update(topic="   "), "topic must not be empty"),
        (lambda d: d["xai"].update(topic="   "), "topic must not be empty"),
        (lambda d: d["xai"].update(max_entries=0), "max_entries"),
        (lambda d: d["event_store"].update(url="ftp://event-store"), "must start with http:// or https://"),
        (lambda d: d["event_store"].update(timeout_seconds=0), "timeout_seconds"),
        (lambda d: d["health"].update(interval_seconds=-1), "interval_seconds"),
        (lambda d: d.update(uc="UC 5"), "uc may contain only"),
        (lambda d: d.update(uc="-UC5"), "uc may contain only"),
        (lambda d: d.update(uc=""), "uc may contain only"),
        (lambda d: d["filters"].update(include_rules="20"), "include_rules"),
        (lambda d: d.update(priority_overrides=["20", "critical"]), "priority_overrides"),
        (lambda d: d.update(priority_overrides={"20": "urgent"}), "priority_overrides"),
        (lambda d: d["kafka"].update(security="sasl"), "kafka.security"),
        (lambda d: d.update(unknown_key=True), "unknown_key"),
        (lambda d: d["output"].update(health_topic="{uc}.{env}.health"), "output.health_topic"),
    ],
    ids=[
        "blank-topic",
        "blank-xai-topic",
        "zero-xai-max-entries",
        "non-http-event-store",
        "zero-timeout",
        "negative-interval",
        "uc-with-space",
        "uc-leading-dash",
        "uc-empty",
        "include-rules-not-list",
        "overrides-not-mapping",
        "override-unknown-priority",
        "unknown-security",
        "unknown-key",
        "unrendered-health-topic",
    ],
)
def test_invalid_values_are_refused_with_field_in_message(tmp_path, mutate, message):
    error = config_error(tmp_path, mutate)
    assert error.startswith("invalid configuration in ")
    assert message in error


def test_event_store_url_trailing_slash_is_stripped(tmp_path):
    data = base_config_dict()
    data["event_store"]["url"] = "https://event-store:8443/"
    config = load_config(write_config(tmp_path, data), environ={})
    assert config.event_store.url == "https://event-store:8443"


def test_xai_defaults_and_env_override(tmp_path):
    path = write_config(tmp_path, base_config_dict())
    config = load_config(
        path, environ={"SECANOD_GW_XAI__ENABLED": "false", "SECANOD_GW_XAI__MAX_ENTRIES": "25"}
    )
    assert config.xai.enabled is False
    assert config.xai.topic == "secanod.int.xai"
    assert config.xai.max_entries == 25


def test_numeric_rule_ids_are_stringified(tmp_path):
    data = base_config_dict()
    data["filters"]["include_rules"] = [20, 4]
    data["priority_overrides"] = {20: "critical"}
    config = load_config(write_config(tmp_path, data), environ={})
    assert config.filters.include_rules == ["20", "4"]
    assert config.priority_overrides == {"20": "critical"}


def test_topics_render_uc_placeholder(tmp_path):
    config = load_config(write_config(tmp_path, base_config_dict()), environ={"SECANOD_GW_UC": "UC_2"})
    assert config.alerts_topic == "UC_2.SECANOD.alerts"
    assert config.health_topic == "UC_2.SECANOD.health"


def test_config_path_comes_from_env_and_unrelated_vars_are_ignored(tmp_path):
    path = write_config(tmp_path, base_config_dict())
    config = load_config(environ={"SECANOD_GW_CONFIG": path, "UC": "UC9", "OTHER_SECANOD_GW_UC": "UC9"})
    assert config.uc == "UC5"


def test_explicit_path_wins_over_env_config_path(tmp_path):
    path = write_config(tmp_path, base_config_dict())
    config = load_config(path, environ={"SECANOD_GW_CONFIG": str(tmp_path / "missing.yaml")})
    assert config.uc == "UC5"


def test_env_override_maps_rule_alerts_section_name(tmp_path):
    path = write_config(tmp_path, base_config_dict())
    config = load_config(
        path,
        environ={
            "SECANOD_GW_SOURCES__RULE_ALERTS__ENABLED": "false",
            "SECANOD_GW_SOURCES__RULE_ALERTS__TOPIC": "other.rule-alerts",
            "SECANOD_GW_FILTERS__EXCLUDE_RULES": "[4, 5]",
        },
    )
    assert config.sources.rule_alerts.enabled is False
    assert config.sources.rule_alerts.topic == "other.rule-alerts"
    assert config.sources.enabled_names() == []
    assert config.filters.exclude_rules == ["4", "5"]


def test_env_value_that_is_not_yaml_is_kept_as_string(tmp_path):
    path = write_config(tmp_path, base_config_dict())
    config = load_config(path, environ={"SECANOD_GW_RULE_SET_ID": "rules: [unclosed"})
    assert config.rule_set_id == "rules: [unclosed"


def test_env_override_validation_error_is_reported(tmp_path):
    path = write_config(tmp_path, base_config_dict())
    with pytest.raises(ValueError, match="min_priority"):
        load_config(path, environ={"SECANOD_GW_FILTERS__MIN_PRIORITY": "urgent"})


def test_missing_config_file_is_reported(tmp_path):
    with pytest.raises(ValueError, match="cannot read configuration file"):
        load_config(tmp_path / "missing.yaml", environ={})


def test_invalid_yaml_file_is_reported(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("uc: [UC5\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid YAML in configuration file"):
        load_config(path, environ={})


def test_empty_config_file_reports_missing_required_fields(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid configuration") as excinfo:
        load_config(path, environ={})
    assert "uc" in str(excinfo.value) and "sources" in str(excinfo.value)


def test_non_mapping_config_file_is_refused(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("- uc: UC5\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must contain a YAML mapping"):
        load_config(path, environ={})


def test_masked_config_masks_values_under_secret_looking_keys():
    config = make_config(priority_overrides={"token": "high", "20": "critical"})
    masked = masked_config(config)
    assert masked["priority_overrides"] == {"token": "********", "20": "critical"}
    assert masked["kafka"]["bootstrap"] == "broker:9092"


def test_auth_defaults_are_empty_and_public_reads_remain_open():
    config = make_config()
    assert config.api.auth.keys == []
    assert config.api.auth.read_requires_auth is False


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def auth_key(name: str = "operator", role: str = "operator", text: str = "test-input") -> dict[str, str]:
    return {"name": name, "role": role, "api_key_hash": digest(text)}


def test_auth_keys_load_from_yaml_and_mask_hash():
    config = make_config(api={"auth": {"read_requires_auth": True, "keys": [auth_key()]}})
    assert config.api.auth.read_requires_auth is True
    assert config.api.auth.keys[0].name == "operator"
    assert config.api.auth.keys[0].role == "operator"
    assert len(config.api.auth.keys[0].api_key_hash) == 64
    assert masked_config(config)["api"]["auth"]["keys"][0]["api_key_hash"] == "********"


def test_auth_keys_load_from_environment_override(tmp_path):
    raw = str([auth_key("env-operator", "operator", "env-credential")]).replace("'", '"')
    config = load_config(
        write_config(tmp_path, base_config_dict()),
        environ={"SECANOD_GW_API__AUTH__KEYS": raw, "SECANOD_GW_API__AUTH__READ_REQUIRES_AUTH": "true"},
    )
    assert config.api.auth.keys[0].name == "env-operator"
    assert config.api.auth.read_requires_auth is True


@pytest.mark.parametrize(
    ("key", "message"),
    [
        ({**auth_key(), "api_key_hash": digest("x").upper()}, "api_key_hash"),
        ({**auth_key(), "api_key_hash": "not-a-sha256-hash"}, "api_key_hash"),
        ({**auth_key(), "role": "reader"}, "role"),
        ({**auth_key(), "name": " "}, "name must not be empty"),
        ({**auth_key(), "unexpected": True}, "unexpected"),
    ],
    ids=["uppercase-hash", "malformed-hash", "unknown-role", "blank-name", "unknown-field"],
)
def test_invalid_auth_key_values_are_refused(key, message):
    with pytest.raises(ValueError) as excinfo:
        make_config(api={"auth": {"keys": [key]}})
    assert message in str(excinfo.value)


@pytest.mark.parametrize(
    "keys",
    [
        [auth_key("one", "operator", "one-credential"), auth_key("one", "admin", "two-credential")],
        [auth_key("one", "operator", "same-credential"), auth_key("two", "admin", "same-credential")],
    ],
    ids=["duplicate-name", "duplicate-hash"],
)
def test_duplicate_auth_key_names_and_hashes_are_refused(keys):
    with pytest.raises(ValueError, match="must be unique"):
        make_config(api={"auth": {"keys": keys}})


def test_masked_config_uses_aliases_and_keeps_lists():
    config = make_config(filters={"include_rules": ["20", "4"]})
    masked = masked_config(config)
    assert "rule-alerts" in masked["sources"]
    assert masked["filters"]["include_rules"] == ["20", "4"]


def test_enabled_names_lists_detections_when_enabled():
    sources = SourcesConfig.model_validate(
        {
            "rule-alerts": {"enabled": True, "topic": "secanod.int.rule-alerts"},
            "detections": {"enabled": True, "topic": "secanod.int.detections"},
        }
    )
    assert sources.enabled_names() == ["rule-alerts", "detections"]


def test_kafka_flow_control_defaults_and_env_override(tmp_path):
    path = write_config(tmp_path, base_config_dict())
    config = load_config(
        path,
        environ={
            "SECANOD_GW_KAFKA__CONSUMER_FETCH_MAX_BYTES": "4096",
            "SECANOD_GW_KAFKA__CONSUMER_MAX_PARTITION_FETCH_BYTES": "1024",
            "SECANOD_GW_KAFKA__CONSUMER_MAX_POLL_RECORDS": "7",
            "SECANOD_GW_KAFKA__PRODUCER_MAX_BATCH_SIZE": "512",
            "SECANOD_GW_KAFKA__PRODUCER_MAX_REQUEST_SIZE": "2048",
            "SECANOD_GW_KAFKA__PRODUCER_LINGER_MS": "3",
            "SECANOD_GW_KAFKA__PRODUCER_MAX_INFLIGHT_MESSAGES": "2",
            "SECANOD_GW_KAFKA__PRODUCER_MAX_INFLIGHT_BYTES": "2048",
        },
    )
    assert config.kafka.consumer_fetch_max_bytes == 4096
    assert config.kafka.consumer_max_partition_fetch_bytes == 1024
    assert config.kafka.consumer_max_poll_records == 7
    assert config.kafka.producer_max_batch_size == 512
    assert config.kafka.producer_max_request_size == 2048
    assert config.kafka.producer_linger_ms == 3
    assert config.kafka.producer_max_inflight_messages == 2
    assert config.kafka.producer_max_inflight_bytes == 2048

    defaults = make_config()
    assert defaults.kafka.consumer_fetch_max_bytes == 1024 * 1024
    assert defaults.kafka.consumer_max_partition_fetch_bytes == 256 * 1024
    assert defaults.kafka.consumer_max_poll_records == 100
    assert defaults.kafka.producer_max_batch_size == 16 * 1024
    assert defaults.kafka.producer_max_request_size == 1024 * 1024
    assert defaults.kafka.producer_linger_ms == 0
    assert defaults.kafka.producer_max_inflight_messages == 1
    assert defaults.kafka.producer_max_inflight_bytes == 1024 * 1024


@pytest.mark.parametrize(
    ("override", "message"),
    [
        (
            {"consumer_fetch_max_bytes": 100, "consumer_max_partition_fetch_bytes": 101},
            "consumer_max_partition_fetch_bytes",
        ),
        ({"producer_max_batch_size": 2049, "producer_max_request_size": 2048}, "producer_max_batch_size"),
        (
            {
                "producer_max_batch_size": 512,
                "producer_max_request_size": 2048,
                "producer_max_inflight_bytes": 2047,
            },
            "producer_max_inflight_bytes",
        ),
        ({"consumer_max_poll_records": 0}, "consumer_max_poll_records"),
        ({"producer_max_inflight_messages": 0}, "producer_max_inflight_messages"),
        ({"producer_linger_ms": -1}, "producer_linger_ms"),
    ],
    ids=[
        "partition-fetch-exceeds-total-fetch",
        "batch-exceeds-request",
        "inflight-bytes-below-request",
        "zero-poll-records",
        "zero-inflight-messages",
        "negative-linger",
    ],
)
def test_invalid_kafka_flow_control_values_are_refused(override, message):
    with pytest.raises(ValueError) as excinfo:
        make_config(kafka=override)
    assert message in str(excinfo.value)
