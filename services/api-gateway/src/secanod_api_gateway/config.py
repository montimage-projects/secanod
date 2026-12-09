"""Configuration loading and validation for the API Gateway."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ENV_PREFIX = "SECANOD_GW_"
DEFAULT_CONFIG_PATH = "config/poc.yaml"

Priority = Literal["critical", "high", "medium", "low"]
PRIORITY_ORDER: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class KafkaConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bootstrap: str = "127.0.0.1:9092"
    security: Literal["plaintext", "tls"] = "plaintext"
    client_id: str = "secanod-api-gateway"
    group_id: str = "secanod-api-gateway"
    tls_ca_file: str | None = None
    tls_cert_file: str | None = None
    tls_key_file: str | None = None
    consumer_fetch_max_bytes: int = Field(default=1024 * 1024, gt=0)
    consumer_max_partition_fetch_bytes: int = Field(default=256 * 1024, gt=0)
    consumer_max_poll_records: int = Field(default=100, gt=0)
    producer_max_batch_size: int = Field(default=16 * 1024, gt=0)
    producer_max_request_size: int = Field(default=1024 * 1024, gt=0)
    producer_linger_ms: int = Field(default=0, ge=0)
    producer_max_inflight_messages: int = Field(default=1, gt=0)
    producer_max_inflight_bytes: int = Field(default=1024 * 1024, gt=0)

    @model_validator(mode="after")
    def flow_control_limits_are_consistent(self) -> KafkaConfig:
        if self.consumer_max_partition_fetch_bytes > self.consumer_fetch_max_bytes:
            raise ValueError(
                "kafka.consumer_max_partition_fetch_bytes must not exceed kafka.consumer_fetch_max_bytes"
            )
        if self.producer_max_batch_size > self.producer_max_request_size:
            raise ValueError("kafka.producer_max_batch_size must not exceed kafka.producer_max_request_size")
        if self.producer_max_inflight_bytes < self.producer_max_request_size:
            raise ValueError(
                "kafka.producer_max_inflight_bytes must be at least kafka.producer_max_request_size"
            )
        return self


class SourceConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    topic: str

    @field_validator("topic")
    @classmethod
    def topic_not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("topic must not be empty")
        return value


class SourcesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_alerts: SourceConfig = Field(alias="rule-alerts")
    detections: SourceConfig

    def enabled_names(self) -> list[str]:
        names = []
        if self.rule_alerts.enabled:
            names.append("rule-alerts")
        if self.detections.enabled:
            names.append("detections")
        return names


class XaiConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    topic: str = "secanod.int.xai"
    max_entries: int = Field(default=10000, gt=0)

    @field_validator("topic")
    @classmethod
    def topic_not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("topic must not be empty")
        return value


class OutputConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alerts_topic: str = "{uc}.SECANOD.alerts"
    health_topic: str = "{uc}.SECANOD.health"


class FiltersConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    include_rules: list[str] = Field(default_factory=list)
    exclude_rules: list[str] = Field(default_factory=list)
    min_priority: Priority = "low"

    @field_validator("include_rules", "exclude_rules", mode="before")
    @classmethod
    def stringify_rule_ids(cls, value: Any) -> Any:
        if isinstance(value, list):
            return [str(item) for item in value]
        return value

    @model_validator(mode="after")
    def no_include_exclude_overlap(self) -> FiltersConfig:
        overlap = sorted(set(self.include_rules) & set(self.exclude_rules))
        if overlap:
            raise ValueError(f"include_rules and exclude_rules overlap: {', '.join(overlap)}")
        return self


class EventStoreConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = "http://127.0.0.1:19131"
    timeout_seconds: float = Field(default=2.0, gt=0)

    @field_validator("url")
    @classmethod
    def http_url(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("event_store.url must start with http:// or https://")
        return value.rstrip("/")


class AuthKeyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    role: Literal["operator", "admin"]
    api_key_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("name")
    @classmethod
    def name_not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("auth key name must not be empty")
        return value


class AuthConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    read_requires_auth: bool = False
    keys: list[AuthKeyConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def unique_key_names_and_hashes(self) -> AuthConfig:
        names = [key.name for key in self.keys]
        if len(names) != len(set(names)):
            raise ValueError("api.auth key names must be unique")
        hashes = [key.api_key_hash for key in self.keys]
        if len(hashes) != len(set(hashes)):
            raise ValueError("api.auth key hashes must be unique")
        return self


class ApiConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    read_only: bool = True
    feedback: bool = False
    auth: AuthConfig = Field(default_factory=AuthConfig)


class HealthConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interval_seconds: float = Field(default=10.0, gt=0)


class GatewayConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    uc: str
    kafka: KafkaConfig = Field(default_factory=KafkaConfig)
    sources: SourcesConfig
    xai: XaiConfig = Field(default_factory=XaiConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    filters: FiltersConfig = Field(default_factory=FiltersConfig)
    priority_overrides: dict[str, Priority] = Field(default_factory=dict)
    event_store: EventStoreConfig = Field(default_factory=EventStoreConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)
    health: HealthConfig = Field(default_factory=HealthConfig)
    rule_set_id: str | None = None

    @field_validator("uc")
    @classmethod
    def valid_uc(cls, value: str) -> str:
        import re

        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", value):
            raise ValueError("uc may contain only letters, digits, '_' and '-', and must not be empty")
        return value

    @field_validator("priority_overrides", mode="before")
    @classmethod
    def stringify_override_keys(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {str(key): item for key, item in value.items()}
        return value

    @model_validator(mode="after")
    def rendered_topics_are_concrete(self) -> GatewayConfig:
        for name, template in (
            ("output.alerts_topic", self.output.alerts_topic),
            ("output.health_topic", self.output.health_topic),
        ):
            rendered = self.render_topic(template)
            if not rendered or "{" in rendered or "}" in rendered:
                raise ValueError(f"{name} must render to a concrete topic")
        return self

    @property
    def detections_enabled(self) -> bool:
        return self.sources.detections.enabled

    def render_topic(self, template: str) -> str:
        return template.replace("{uc}", self.uc)

    @property
    def alerts_topic(self) -> str:
        return self.render_topic(self.output.alerts_topic)

    @property
    def health_topic(self) -> str:
        return self.render_topic(self.output.health_topic)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _assign_path(root: dict[str, Any], path: list[str], value: Any) -> None:
    current = root
    for part in path[:-1]:
        current = current.setdefault(part, {})
    current[path[-1]] = value


def _env_overrides(environ: dict[str, str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, raw in sorted(environ.items()):
        if not key.startswith(ENV_PREFIX) or key == f"{ENV_PREFIX}CONFIG":
            continue
        suffix = key[len(ENV_PREFIX) :]
        path = [
            part.lower().replace("_", "-") if part.lower() == "rule_alerts" else part.lower()
            for part in suffix.split("__")
        ]
        try:
            value = yaml.safe_load(raw)
        except yaml.YAMLError:
            value = raw
        _assign_path(result, path, value)
    return result


def load_config(path: str | Path | None = None, environ: dict[str, str] | None = None) -> GatewayConfig:
    """Load YAML configuration and apply ``SECANOD_GW_*`` environment overrides."""

    env = dict(os.environ if environ is None else environ)
    config_path = Path(path or env.get(f"{ENV_PREFIX}CONFIG", DEFAULT_CONFIG_PATH))
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read configuration file {config_path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML in configuration file {config_path}: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"configuration file {config_path} must contain a YAML mapping")
    merged = _deep_merge(raw, _env_overrides(env))
    try:
        return GatewayConfig.model_validate(merged)
    except Exception as exc:
        raise ValueError(f"invalid configuration in {config_path}: {exc}") from exc


def masked_config(config: GatewayConfig) -> dict[str, Any]:
    """Return the effective configuration with secret-looking scalar values masked."""

    def mask(value: Any, key: str = "") -> Any:
        lowered = key.lower()
        if any(marker in lowered for marker in ("password", "token", "secret", "api_key")):
            return "********" if value is not None else None
        if isinstance(value, dict):
            return {item_key: mask(item_value, item_key) for item_key, item_value in value.items()}
        if isinstance(value, list):
            return [mask(item) for item in value]
        return value

    return mask(config.model_dump(mode="json", by_alias=True))
