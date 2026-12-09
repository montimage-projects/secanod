from datetime import UTC, datetime

import pytest
from jsonschema import ValidationError

from secanod_llm_engine.config import ConfigurationError, EngineConfig
from secanod_llm_engine.contracts import validate_message
from secanod_llm_engine.timeutil import format_z


def valid_o5():
    return {
        "eventId": "e1",
        "eventType": "AnomalyClassified",
        "eventSource": "secanod.llm-engine.test",
        "timestamp": format_z(datetime(2026, 1, 1, tzinfo=UTC)),
        "specVersion": "1.0",
        "payload": {
            "detectionId": "det-1",
            "uc": "UC5",
            "entity": {"ip": "10.0.0.1", "assetId": None},
            "window": {
                "start": format_z(datetime(2026, 1, 1, tzinfo=UTC)),
                "end": format_z(datetime(2026, 1, 1, 0, 0, 10, tzinfo=UTC)),
            },
            "label": "test",
            "mitre": ["T1498"],
            "confidence": 0.5,
            "priority": "high",
            "indicators": [
                {"signal": "network_flow", "score": 0.5},
                {"signal": "application_behavior", "score": 0.6},
            ],
            "relatedRuleAlerts": [],
            "model": {"name": "mock", "version": "test", "profile": "central"},
        },
    }


def test_o5_schema_accepts_valid_message():
    validate_message(valid_o5(), "o5-anomaly-classified.schema.json")


def test_o5_schema_rejects_missing_contributing_signals():
    message = valid_o5()
    del message["payload"]["indicators"]
    with pytest.raises(ValidationError):
        validate_message(message, "o5-anomaly-classified.schema.json")


def test_config_rejects_single_indicator_gate():
    with pytest.raises(ConfigurationError):
        EngineConfig(min_independent_indicators=1).validate()


def test_external_llm_refused_without_public_opt_in(monkeypatch):
    config = EngineConfig(llm_base_url="https://llm.example.invalid/v1")
    with pytest.raises(ConfigurationError):
        config.assert_llm_allowed()
    public = EngineConfig(
        llm_base_url="https://llm.example.invalid/v1",
        allow_external_llm=True,
        dataset_classification="public",
    )
    public.assert_llm_allowed()


ENGINE_ENV = (
    "SECANOD_INSTANCE",
    "PROFILE",
    "SECANOD_DATASET_CLASSIFICATION",
    "SECANOD_WINDOW_SECONDS",
    "SECANOD_WINDOW_STEP_SECONDS",
    "SECANOD_MIN_INDEPENDENT_INDICATORS",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "LLM_TIMEOUT_SECONDS",
    "ALLOW_EXTERNAL_LLM",
    "LLM_ON_PREM_ALLOWLIST",
    "SECANOD_EVENT_STORE_URL",
    "SECANOD_EVENT_STORE_TIMEOUT_SECONDS",
    "SECANOD_BASELINE_TRAINING_PERIOD_SECONDS",
)


@pytest.fixture
def clean_env(monkeypatch):
    for name in ENGINE_ENV:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_from_file_reads_profile_sections(tmp_path, clean_env):
    profile = tmp_path / "profile.yaml"
    profile.write_text(
        "uc: UC9\nwindow: {seconds: 20, step_seconds: 5}\n"
        "correlation: {min_independent_indicators: 3}\n",
        encoding="utf-8",
    )
    config = EngineConfig.from_file(profile)
    assert (config.uc, config.window_seconds, config.window_step_seconds) == ("UC9", 20, 5)
    assert config.min_independent_indicators == 3
    assert config.event_source == "secanod.llm-engine.poc"


def test_from_file_reads_signal_and_scope_sections(tmp_path, clean_env):
    profile = tmp_path / "profile.yaml"
    profile.write_text(
        "uc: UC2\n"
        "signals:\n"
        "  network_flow:\n"
        "    detector: isolation_forest\n"
        "  rule_alert:\n"
        "    detector: rule_alert\n"
        "scope:\n"
        "  protocols: [OCPP_EXAMPLE]\n"
        "  threat_classes: [dos_flooding_heartbeat]\n",
        encoding="utf-8",
    )
    config = EngineConfig.from_file(profile)
    assert config.signal_detectors == (
        ("network_flow", "isolation_forest"),
        ("rule_alert", "rule_alert"),
    )
    assert config.scoped_signal_types == ("network_flow", "rule_alert")
    assert config.detector_signals("isolation_forest") == ("network_flow",)
    assert config.scope_protocols == ("OCPP_EXAMPLE",)
    assert config.scope_threat_classes == ("dos_flooding_heartbeat",)


@pytest.mark.parametrize(
    "content",
    [
        "signals: [network_flow]\n",
        "signals:\n  network_flow:\n    detector: unsupported\n",
        "signals:\n  network_flow:\n    detector: [isolation_forest]\n",
        "scope: [OCPP_EXAMPLE]\n",
        "scope: []\n",
        "scope:\n  protocols: OCPP_EXAMPLE\n",
    ],
)
def test_from_file_rejects_invalid_signal_and_scope_sections(tmp_path, clean_env, content):
    profile = tmp_path / "profile.yaml"
    profile.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigurationError):
        EngineConfig.from_file(profile)


def test_from_file_environment_overrides_profile(tmp_path, clean_env):
    profile = tmp_path / "profile.yaml"
    profile.write_text("window: {seconds: 20}\n", encoding="utf-8")
    clean_env.setenv("SECANOD_WINDOW_SECONDS", "30")
    clean_env.setenv("SECANOD_INSTANCE", "lab")
    clean_env.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1/")
    clean_env.setenv("ALLOW_EXTERNAL_LLM", "TRUE")
    config = EngineConfig.from_file(profile)
    assert config.window_seconds == 30
    assert config.event_source == "secanod.llm-engine.lab"
    assert config.llm_base_url == "http://127.0.0.1:9/v1"
    assert config.allow_external_llm is True


def test_from_file_without_path_and_empty_profile_use_defaults(tmp_path, clean_env):
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert EngineConfig.from_file(None) == EngineConfig()
    assert EngineConfig.from_file(empty) == EngineConfig()


def test_from_file_rejects_non_mapping_profile(tmp_path, clean_env):
    profile = tmp_path / "list.yaml"
    profile.write_text("- uc: UC5\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="mapping"):
        EngineConfig.from_file(profile)


def test_from_file_validates_environment_values(clean_env):
    clean_env.setenv("SECANOD_MIN_INDEPENDENT_INDICATORS", "1")
    with pytest.raises(ConfigurationError, match="at least 2"):
        EngineConfig.from_file(None)


def test_from_file_rejects_non_mapping_window_section(tmp_path, clean_env):
    profile = tmp_path / "profile.yaml"
    profile.write_text("window: [10]\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        EngineConfig.from_file(profile)


@pytest.mark.parametrize("section", ("window", "correlation"))
@pytest.mark.parametrize("value", ("[10]", "10", "invalid"))
def test_from_file_rejects_non_mapping_window_or_correlation_section(
    tmp_path, clean_env, section, value
):
    profile = tmp_path / "profile.yaml"
    profile.write_text(f"{section}: {value}\n", encoding="utf-8")
    with pytest.raises(
        ConfigurationError, match=f"profile {section} section must contain a mapping"
    ):
        EngineConfig.from_file(profile)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"profile": "edge"}, "PROFILE=central"),
        ({"window_seconds": 0}, "positive"),
        ({"window_step_seconds": -1}, "positive"),
        ({"window_seconds": 5, "window_step_seconds": 10}, "must not exceed"),
    ],
)
def test_validate_rejects_unsupported_settings(kwargs, message):
    with pytest.raises(ConfigurationError, match=message):
        EngineConfig(**kwargs).validate()


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8801/v1",
        "http://localhost:8801/v1",
        "http://10.1.2.3/v1",
        "http://[::1]:8801/v1",
    ],
)
def test_on_premises_llm_endpoints_are_allowed(url):
    EngineConfig(llm_base_url=url).assert_llm_allowed()


@pytest.mark.parametrize(
    "url",
    [
        "http://100.64.0.1:8801/v1",
        "http://100.100.10.20:8801/v1",
        "http://100.127.255.254:8801/v1",
    ],
)
def test_configured_on_prem_allowlist_accepts_rfc6598_endpoints(url):
    config = EngineConfig(
        llm_base_url=url,
        llm_on_prem_allowlist=("100.64.0.0/10",),
    )
    config.assert_llm_allowed()


def test_rfc6598_endpoint_is_refused_with_default_empty_allowlist():
    config = EngineConfig(llm_base_url="http://100.100.10.20:8801/v1")
    with pytest.raises(ConfigurationError, match="external LLM endpoint refused"):
        config.assert_llm_allowed()


@pytest.mark.parametrize(
    "url",
    [
        "http://100.63.255.255:8801/v1",
        "http://100.128.0.0:8801/v1",
        "https://8.8.8.8/v1",
    ],
)
def test_on_prem_allowlist_still_refuses_outside_endpoints(url):
    config = EngineConfig(
        llm_base_url=url,
        llm_on_prem_allowlist=("100.64.0.0/10",),
    )
    with pytest.raises(ConfigurationError, match="external LLM endpoint refused"):
        config.assert_llm_allowed()


def test_on_prem_allowlist_accepts_exact_hostname():
    config = EngineConfig(
        llm_base_url="http://llm-overlay.example.internal:8801/v1",
        llm_on_prem_allowlist=("LLM-Overlay.EXAMPLE.internal.",),
    )
    config.assert_llm_allowed()


def test_from_file_reads_llm_on_prem_allowlist(tmp_path, clean_env):
    profile = tmp_path / "profile.yaml"
    profile.write_text(
        "llm:\n  on_prem_allowlist:\n    - 100.64.0.0/10\n    - llm-overlay.example.internal\n",
        encoding="utf-8",
    )
    config = EngineConfig.from_file(profile)
    assert config.llm_on_prem_allowlist == ("100.64.0.0/10", "llm-overlay.example.internal")


def test_from_file_environment_overrides_llm_on_prem_allowlist(tmp_path, clean_env):
    profile = tmp_path / "profile.yaml"
    profile.write_text("llm:\n  on_prem_allowlist: [192.0.2.10]\n", encoding="utf-8")
    clean_env.setenv("LLM_ON_PREM_ALLOWLIST", "100.64.0.0/10, llm-overlay.example.internal")
    config = EngineConfig.from_file(profile)
    assert config.llm_on_prem_allowlist == ("100.64.0.0/10", "llm-overlay.example.internal")


@pytest.mark.parametrize(
    "value",
    [
        "not a hostname",
        "bad_host",
        "100.64.0.1/10",
        "100.64.0.0/33",
    ],
)
def test_on_prem_allowlist_rejects_invalid_entries(value):
    with pytest.raises(ConfigurationError, match="CIDRs, IP addresses, or exact hostnames"):
        EngineConfig(llm_on_prem_allowlist=(value,)).validate()


def test_from_file_rejects_non_mapping_llm_section(tmp_path, clean_env):
    profile = tmp_path / "profile.yaml"
    profile.write_text("llm: [100.64.0.0/10]\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="profile llm section must contain a mapping"):
        EngineConfig.from_file(profile)


def test_llm_url_without_host_is_refused():
    with pytest.raises(ConfigurationError, match="no host"):
        EngineConfig(llm_base_url="not-a-url").assert_llm_allowed()


def test_external_llm_refused_for_non_public_data_even_with_opt_in():
    config = EngineConfig(
        llm_base_url="https://8.8.8.8/v1",
        allow_external_llm=True,
        dataset_classification="confidential",
    )
    with pytest.raises(ConfigurationError, match="external LLM endpoint refused"):
        config.assert_llm_allowed()


def test_validate_message_uses_custom_schema_dir(tmp_path):
    (tmp_path / "tiny.schema.json").write_text(
        '{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object",'
        ' "required": ["a"]}',
        encoding="utf-8",
    )
    validate_message({"a": 1}, "tiny.schema.json", schema_dir=tmp_path)
    with pytest.raises(ValidationError):
        validate_message({}, "tiny.schema.json", schema_dir=tmp_path)


def test_baseline_training_period_defaults_to_at_least_two_weeks(clean_env):
    config = EngineConfig.from_file(None)
    assert config.baseline_training_period_seconds >= 14 * 24 * 60 * 60
    assert config.event_store_url is None


def test_baseline_configuration_is_configurable_from_profile_and_env(tmp_path, clean_env):
    profile = tmp_path / "profile.yaml"
    profile.write_text(
        "event_store:\n"
        "  url: http://127.0.0.1:19120\n"
        "  timeout_seconds: 4\n"
        "baseline:\n"
        "  initial_training_period_seconds: 86400\n",
        encoding="utf-8",
    )
    config = EngineConfig.from_file(profile)
    assert config.event_store_url == "http://127.0.0.1:19120"
    assert config.event_store_timeout_seconds == 4
    assert config.baseline_training_period_seconds == 86400

    clean_env.setenv("SECANOD_EVENT_STORE_URL", "http://127.0.0.1:29120")
    clean_env.setenv("SECANOD_BASELINE_TRAINING_PERIOD_SECONDS", "172800")
    overridden = EngineConfig.from_file(profile)
    assert overridden.event_store_url == "http://127.0.0.1:29120"
    assert overridden.baseline_training_period_seconds == 172800


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"event_store_url": "ftp://example.invalid"}, "absolute http or https URL"),
        ({"event_store_timeout_seconds": 0}, "timeout_seconds must be positive"),
        ({"baseline_training_period_seconds": 0}, "training_period_seconds must be positive"),
        (
            {"event_store_url": "http://127.0.0.1:19120", "dataset_classification": "sensitive"},
            "public or internal dataset classification",
        ),
    ],
)
def test_baseline_configuration_validation(kwargs, message):
    with pytest.raises(ConfigurationError, match=message):
        EngineConfig(**kwargs).validate()
