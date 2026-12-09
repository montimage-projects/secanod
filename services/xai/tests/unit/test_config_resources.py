from __future__ import annotations

from pathlib import Path

import pytest

from secanod_xai import resources
from secanod_xai.config import load_config


def _env(tmp_path: Path, **values: str) -> dict[str, str]:
    """An explicit environment that points at a config file that does not exist (defaults only)."""
    return {"XAI_CONFIG_FILE": str(tmp_path / "absent.yaml"), **values}


def test_every_documented_environment_override_is_applied(tmp_path):
    config = load_config(
        env=_env(
            tmp_path,
            XAI_UC="UC2",
            XAI_INSTANCE="lab",
            XAI_MODE="llm",
            XAI_RELATED_WINDOW_SECONDS="12.5",
            XAI_RELATED_ALERT_LIMIT="3",
            XAI_REPORT_MAX_BYTES="4096",
            XAI_LLM_BASE_URL="http://10.0.0.5:8000/v1/",
            XAI_LLM_MODEL="m",
            XAI_LLM_TIMEOUT_SECONDS="3",
            XAI_ALLOW_EXTERNAL_LLM="yes",
            XAI_LLM_ANONYMIZE_EXTERNAL="yes",
            XAI_LLM_MAX_CONCURRENT_REQUESTS="2",
            XAI_LLM_ALLOWED_ONPREM_ENDPOINTS="100.64.0.0/10, llm-overlay.internal",
            XAI_KAFKA_BOOTSTRAP_SERVERS="127.0.0.1:9",
            XAI_RULE_ALERTS_TOPIC="t.rules",
            XAI_DETECTIONS_TOPIC="t.det",
            XAI_XAI_TOPIC="t.xai",
            XAI_KAFKA_GROUP_ID="g",
            XAI_KAFKA_PROCESSING_QUEUE_SIZE="4",
            XAI_KAFKA_REPORT_WORKERS="3",
            XAI_EVENT_STORE_BASE_URL="http://127.0.0.1:19120/",
            XAI_EVENT_STORE_TIMEOUT_SECONDS="2.5",
            XAI_EVENT_STORE_HISTORY_LIMIT="7",
            XAI_EVENT_STORE_CACHE_TTL_SECONDS="2.5",
            XAI_RULE_CATALOGUE="/x/catalogue.yaml",
            XAI_ELEMENT_POLICY="/x/policy.yaml",
            XAI_PLAYBOOK_CATALOGUE="/x/playbooks.yaml",
        )
    )
    assert (config.uc, config.instance, config.mode, config.related_window_seconds) == (
        "UC2",
        "lab",
        "llm",
        12.5,
    )
    assert config.related_alert_limit == 3
    assert config.report_max_bytes == 4096
    assert config.event_source == "secanod.xai.lab"
    assert config.llm.base_url == "http://10.0.0.5:8000/v1"
    assert (
        config.llm.model,
        config.llm.timeout_seconds,
        config.llm.allow_external,
        config.llm.anonymize_external,
        config.llm.max_concurrent_requests,
    ) == ("m", 3.0, True, True, 2)
    assert config.llm.allowed_onprem_endpoints == ("100.64.0.0/10", "llm-overlay.internal")
    assert config.kafka.bootstrap_servers == "127.0.0.1:9"
    assert (config.kafka.rule_alerts_topic, config.kafka.detections_topic, config.kafka.xai_topic) == (
        "t.rules",
        "t.det",
        "t.xai",
    )
    assert config.kafka.group_id == "g"
    assert config.kafka.processing_queue_size == 4
    assert config.kafka.report_workers == 3
    assert (
        config.event_store.base_url,
        config.event_store.timeout_seconds,
        config.event_store.history_limit,
        config.event_store.cache_ttl_seconds,
    ) == (
        "http://127.0.0.1:19120",
        2.5,
        7,
        2.5,
    )
    assert config.rule_catalogue_path == Path("/x/catalogue.yaml")
    assert config.element_policy_path == Path("/x/policy.yaml")
    assert config.playbook_catalogue_path == Path("/x/playbooks.yaml")


def test_defaults_apply_when_the_config_file_is_absent(tmp_path):
    config = load_config(env=_env(tmp_path))
    assert (config.uc, config.mode, config.related_window_seconds) == ("UC5", "template", 300.0)
    assert config.llm.base_url == "http://127.0.0.1:8801/v1"
    assert config.llm.allow_external is False
    assert config.llm.anonymize_external is False
    assert config.llm.allowed_onprem_endpoints == ()
    assert config.kafka.bootstrap_servers == ""
    assert config.kafka.xai_topic == "secanod.int.xai"
    assert config.kafka.processing_queue_size == 1
    assert config.kafka.report_workers == 4
    assert config.llm.max_concurrent_requests == 1
    assert config.event_store.cache_ttl_seconds == 5.0
    assert config.event_store.base_url == ""
    assert config.event_store.history_limit == 50
    assert config.related_alert_limit == 50
    assert config.report_max_bytes == 1048576


@pytest.mark.parametrize("value", ["0", "false", "no", "off", ""])
def test_allow_external_llm_false_values(tmp_path, value):
    assert load_config(env=_env(tmp_path, XAI_ALLOW_EXTERNAL_LLM=value)).llm.allow_external is False


@pytest.mark.parametrize("value", ["0", "false", "no", "off", ""])
def test_anonymize_external_llm_false_values(tmp_path, value):
    assert load_config(env=_env(tmp_path, XAI_LLM_ANONYMIZE_EXTERNAL=value)).llm.anonymize_external is False


def test_yaml_boolean_llm_flags_are_kept(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text(
        "llm:\n  allow_external: true\n  anonymize_external: true\n  base_url: http://127.0.0.1:1/v1\n"
    )
    config = load_config(path, env={"XAI_UC": "UC5"})
    assert config.llm.allow_external is True
    assert config.llm.anonymize_external is True
    assert config.llm.base_url == "http://127.0.0.1:1/v1"


def test_yaml_allowed_onprem_endpoints_are_kept(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text(
        "llm:\n  allowed_onprem_endpoints:\n    - 100.64.0.0/10\n    - LLM-Overlay.Internal.\n    - 100.64.1.2\n"
    )
    config = load_config(path, env={"XAI_UC": "UC5"})
    assert config.llm.allowed_onprem_endpoints == ("100.64.0.0/10", "llm-overlay.internal", "100.64.1.2")


@pytest.mark.parametrize("value", ["100.64.0.0/33", "bad_host", "https://100.64.1.2"])
def test_invalid_allowed_onprem_endpoint_is_rejected(tmp_path, value):
    path = tmp_path / "c.yaml"
    path.write_text(f"llm:\n  allowed_onprem_endpoints:\n    - {value}\n")
    with pytest.raises(ValueError, match="allowed_onprem_endpoints"):
        load_config(path, env={"XAI_UC": "UC5"})


def test_non_list_allowed_onprem_endpoints_are_rejected(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text("llm:\n  allowed_onprem_endpoints: 100.64.0.0/10\n")
    with pytest.raises(ValueError, match="must be a list"):
        load_config(path, env={"XAI_UC": "UC5"})


def test_empty_allowed_onprem_environment_override(tmp_path):
    assert (
        load_config(env=_env(tmp_path, XAI_LLM_ALLOWED_ONPREM_ENDPOINTS="")).llm.allowed_onprem_endpoints
        == ()
    )


def test_environment_overrides_merge_into_file_sections(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text("kafka:\n  xai_topic: from-file\n  group_id: file-group\n")
    config = load_config(path, env={"XAI_KAFKA_GROUP_ID": "env-group"})
    assert config.kafka.xai_topic == "from-file"
    assert config.kafka.group_id == "env-group"


def test_empty_config_file_uses_defaults(tmp_path):
    path = tmp_path / "empty.yaml"
    path.write_text("")
    assert load_config(path, env={"XAI_UC": "UC3"}).uc == "UC3"


def test_non_mapping_config_file_is_rejected(tmp_path):
    path = tmp_path / "list.yaml"
    path.write_text("- a\n- b\n")
    with pytest.raises(ValueError, match="must contain a mapping"):
        load_config(path, env={"XAI_UC": "UC5"})


def test_unknown_mode_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="mode must be"):
        load_config(env=_env(tmp_path, XAI_MODE="verify-unknown"))


def test_non_numeric_window_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        load_config(env=_env(tmp_path, XAI_RELATED_WINDOW_SECONDS="soon"))


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("XAI_RELATED_ALERT_LIMIT", "0", "related_alert_limit must be a positive integer"),
        ("XAI_REPORT_MAX_BYTES", "0", "report_max_bytes must be a positive integer"),
        ("XAI_KAFKA_PROCESSING_QUEUE_SIZE", "0", "kafka.processing_queue_size must be a positive integer"),
    ],
)
def test_non_positive_size_controls_are_rejected(tmp_path, name, value, message):
    with pytest.raises(ValueError, match=message):
        load_config(env=_env(tmp_path, **{name: value}))


def test_explicit_empty_environment_does_not_read_process_environment(monkeypatch, tmp_path):
    process_config_dir = tmp_path / "process-config"
    process_config_dir.mkdir()
    (process_config_dir / "secanod-xai.yaml").write_text("uc: UC-FROM-CONFIG-DIR\n")
    monkeypatch.setenv("XAI_UC", "UC-FROM-PROCESS")
    monkeypatch.setenv("XAI_INSTANCE", "process-instance")
    monkeypatch.setenv("XAI_CONFIG_DIR", str(process_config_dir))
    monkeypatch.setenv("XAI_KAFKA_GROUP_ID", "process-group")

    config = load_config(env={})

    assert config.uc != "UC-FROM-PROCESS"
    assert config.uc != "UC-FROM-CONFIG-DIR"
    assert config.instance != "process-instance"
    assert config.kafka.group_id != "process-group"


def test_explicit_missing_config_file_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="configuration file does not exist"):
        load_config(tmp_path / "typo.yaml", env={"XAI_UC": "UC5"})
    with pytest.raises(FileNotFoundError, match="configuration file does not exist"):
        load_config(tmp_path / "missing" / "nested.yaml", env={"XAI_UC": "UC5"})
    with pytest.raises(FileNotFoundError, match="configuration file does not exist"):
        load_config(str(tmp_path / "string-path.yaml"), env={"XAI_UC": "UC5"})


def test_schema_and_config_dir_honour_explicit_environment(tmp_path):
    assert resources.schema_dir({"XAI_SCHEMA_DIR": str(tmp_path)}) == tmp_path
    assert resources.config_dir({"XAI_CONFIG_DIR": str(tmp_path)}) == tmp_path


def test_source_checkout_dirs_are_found_from_repo_root():
    root = resources.repo_root()
    assert root is not None
    assert resources.schema_dir({"UNRELATED": "1"}) == root / "schemas"
    assert resources.config_dir({"UNRELATED": "1"}) == root / "config"


def test_packaged_dirs_are_used_outside_a_source_checkout(monkeypatch, tmp_path):
    monkeypatch.setattr(resources, "repo_root", lambda: None)
    monkeypatch.setattr(
        resources, "_resource_dir", lambda part: tmp_path if part in {"contracts", "default_config"} else None
    )
    assert resources.schema_dir({"UNRELATED": "1"}) == tmp_path
    assert resources.config_dir({"UNRELATED": "1"}) == tmp_path


def test_missing_schema_and_config_dirs_raise_with_hint(monkeypatch):
    monkeypatch.setattr(resources, "repo_root", lambda: None)
    monkeypatch.setattr(resources, "_resource_dir", lambda part: None)
    with pytest.raises(FileNotFoundError, match="XAI_SCHEMA_DIR"):
        resources.schema_dir({"UNRELATED": "1"})
    with pytest.raises(FileNotFoundError, match="XAI_CONFIG_DIR"):
        resources.config_dir({"UNRELATED": "1"})


def test_resource_dir_returns_none_for_missing_package_path():
    assert resources._resource_dir("verify-unknown/dir") is None
    assert resources._resource_dir("templates") is not None


@pytest.mark.parametrize(
    ("env_name", "message"),
    [
        ("XAI_KAFKA_REPORT_WORKERS", "kafka.report_workers"),
        ("XAI_LLM_MAX_CONCURRENT_REQUESTS", "llm.max_concurrent_requests"),
    ],
)
def test_parallelism_limits_must_be_positive(tmp_path, env_name, message):
    with pytest.raises(ValueError, match=message):
        load_config(env=_env(tmp_path, **{env_name: "0"}))


def test_event_store_cache_ttl_must_not_be_negative(tmp_path):
    with pytest.raises(ValueError, match="event_store.cache_ttl_seconds"):
        load_config(env=_env(tmp_path, XAI_EVENT_STORE_CACHE_TTL_SECONDS="-0.1"))
