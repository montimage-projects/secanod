from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .event_store import EventStoreConfig
from .resources import config_dir


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


def _parse_onprem_endpoint_entry(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("llm.allowed_onprem_endpoints entries must be strings")
    text = value.strip()
    if not text:
        raise ValueError("llm.allowed_onprem_endpoints entries must not be empty")
    if "/" in text:
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise ValueError(
                "llm.allowed_onprem_endpoints entries must be hostnames, IP addresses, or CIDR ranges"
            ) from exc
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    hostname = text[:-1].lower() if text.endswith(".") else text.lower()
    if not _HOSTNAME_RE.fullmatch(hostname):
        raise ValueError(
            "llm.allowed_onprem_endpoints entries must be hostnames, IP addresses, or CIDR ranges"
        )
    return hostname


def _validate_allowed_onprem_endpoints(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list | tuple):
        raise ValueError(
            "llm.allowed_onprem_endpoints must be a list of hostnames, IP addresses, or CIDR ranges"
        )
    return tuple(dict.fromkeys(_parse_onprem_endpoint_entry(item) for item in value))


def host_matches_allowed_onprem(host: str, entries: tuple[str, ...]) -> bool:
    hostname = host.strip().lower()
    if hostname.endswith("."):
        hostname = hostname[:-1]
    if not hostname:
        return False
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    for item in entries:
        entry = _parse_onprem_endpoint_entry(item)
        if "/" in entry:
            if address is not None and address in ipaddress.ip_network(entry, strict=False):
                return True
        elif address is not None:
            try:
                if address == ipaddress.ip_address(entry):
                    return True
            except ValueError:
                pass
        elif hostname == entry:
            return True
    return False


@dataclass(frozen=True)
class LLMConfig:
    base_url: str
    model: str
    timeout_seconds: float
    allow_external: bool
    anonymize_external: bool
    max_concurrent_requests: int
    allowed_onprem_endpoints: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class KafkaConfig:
    bootstrap_servers: str
    rule_alerts_topic: str
    detections_topic: str
    xai_topic: str
    group_id: str
    processing_queue_size: int
    report_workers: int


@dataclass(frozen=True)
class XAIConfig:
    uc: str
    instance: str
    mode: str
    related_window_seconds: float
    related_alert_limit: int
    report_max_bytes: int
    llm: LLMConfig
    kafka: KafkaConfig
    event_store: EventStoreConfig
    rule_catalogue_path: Path
    element_policy_path: Path
    playbook_catalogue_path: Path

    @property
    def event_source(self) -> str:
        return f"secanod.xai.{self.instance}"


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(config_file: str | Path | None = None, env: dict[str, str] | None = None) -> XAIConfig:
    env = os.environ if env is None else env
    default_file = config_dir(env) / "secanod-xai.yaml"
    explicit = config_file is not None
    selected = Path(config_file) if explicit else Path(env.get("XAI_CONFIG_FILE", default_file))
    if explicit and not selected.exists():
        raise FileNotFoundError(f"configuration file does not exist: {selected}")
    data: dict[str, Any] = {}
    if selected.exists():
        loaded = yaml.safe_load(selected.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"configuration file must contain a mapping: {selected}")
        data = loaded

    overrides: dict[str, Any] = {}
    if "XAI_UC" in env:
        overrides["uc"] = env["XAI_UC"]
    if "XAI_INSTANCE" in env:
        overrides["instance"] = env["XAI_INSTANCE"]
    if "XAI_MODE" in env:
        overrides["mode"] = env["XAI_MODE"]
    if "XAI_RELATED_WINDOW_SECONDS" in env:
        overrides["related_window_seconds"] = float(env["XAI_RELATED_WINDOW_SECONDS"])
    if "XAI_RELATED_ALERT_LIMIT" in env:
        overrides["related_alert_limit"] = int(env["XAI_RELATED_ALERT_LIMIT"])
    if "XAI_REPORT_MAX_BYTES" in env:
        overrides["report_max_bytes"] = int(env["XAI_REPORT_MAX_BYTES"])
    llm_overrides: dict[str, Any] = {}
    if "XAI_LLM_BASE_URL" in env:
        llm_overrides["base_url"] = env["XAI_LLM_BASE_URL"]
    if "XAI_LLM_MODEL" in env:
        llm_overrides["model"] = env["XAI_LLM_MODEL"]
    if "XAI_LLM_TIMEOUT_SECONDS" in env:
        llm_overrides["timeout_seconds"] = float(env["XAI_LLM_TIMEOUT_SECONDS"])
    if "XAI_ALLOW_EXTERNAL_LLM" in env:
        llm_overrides["allow_external"] = _bool(env["XAI_ALLOW_EXTERNAL_LLM"])
    if "XAI_LLM_ANONYMIZE_EXTERNAL" in env:
        llm_overrides["anonymize_external"] = _bool(env["XAI_LLM_ANONYMIZE_EXTERNAL"])
    if "XAI_LLM_MAX_CONCURRENT_REQUESTS" in env:
        llm_overrides["max_concurrent_requests"] = int(env["XAI_LLM_MAX_CONCURRENT_REQUESTS"])
    if "XAI_LLM_ALLOWED_ONPREM_ENDPOINTS" in env:
        raw_endpoints = env["XAI_LLM_ALLOWED_ONPREM_ENDPOINTS"]
        llm_overrides["allowed_onprem_endpoints"] = (
            [] if not raw_endpoints.strip() else raw_endpoints.split(",")
        )
    if llm_overrides:
        overrides["llm"] = llm_overrides
    kafka_overrides: dict[str, Any] = {}
    if "XAI_KAFKA_BOOTSTRAP_SERVERS" in env:
        kafka_overrides["bootstrap_servers"] = env["XAI_KAFKA_BOOTSTRAP_SERVERS"]
    if "XAI_RULE_ALERTS_TOPIC" in env:
        kafka_overrides["rule_alerts_topic"] = env["XAI_RULE_ALERTS_TOPIC"]
    if "XAI_DETECTIONS_TOPIC" in env:
        kafka_overrides["detections_topic"] = env["XAI_DETECTIONS_TOPIC"]
    if "XAI_XAI_TOPIC" in env:
        kafka_overrides["xai_topic"] = env["XAI_XAI_TOPIC"]
    if "XAI_KAFKA_GROUP_ID" in env:
        kafka_overrides["group_id"] = env["XAI_KAFKA_GROUP_ID"]
    if "XAI_KAFKA_PROCESSING_QUEUE_SIZE" in env:
        kafka_overrides["processing_queue_size"] = int(env["XAI_KAFKA_PROCESSING_QUEUE_SIZE"])
    if "XAI_KAFKA_REPORT_WORKERS" in env:
        kafka_overrides["report_workers"] = int(env["XAI_KAFKA_REPORT_WORKERS"])
    if kafka_overrides:
        overrides["kafka"] = kafka_overrides
    event_store_overrides: dict[str, Any] = {}
    if "XAI_EVENT_STORE_BASE_URL" in env:
        event_store_overrides["base_url"] = env["XAI_EVENT_STORE_BASE_URL"]
    if "XAI_EVENT_STORE_TIMEOUT_SECONDS" in env:
        event_store_overrides["timeout_seconds"] = float(env["XAI_EVENT_STORE_TIMEOUT_SECONDS"])
    if "XAI_EVENT_STORE_HISTORY_LIMIT" in env:
        event_store_overrides["history_limit"] = int(env["XAI_EVENT_STORE_HISTORY_LIMIT"])
    if "XAI_EVENT_STORE_CACHE_TTL_SECONDS" in env:
        event_store_overrides["cache_ttl_seconds"] = float(env["XAI_EVENT_STORE_CACHE_TTL_SECONDS"])
    if event_store_overrides:
        overrides["event_store"] = event_store_overrides

    merged = _deep_merge(data, overrides)
    llm = merged.get("llm", {})
    kafka = merged.get("kafka", {})
    event_store = merged.get("event_store", {})
    mode = str(merged.get("mode", "template"))
    if mode not in {"template", "llm"}:
        raise ValueError("mode must be 'template' or 'llm'")
    related_alert_limit = int(merged.get("related_alert_limit", 50))
    if related_alert_limit < 1:
        raise ValueError("related_alert_limit must be a positive integer")
    report_max_bytes = int(merged.get("report_max_bytes", 1048576))
    if report_max_bytes < 1:
        raise ValueError("report_max_bytes must be a positive integer")
    processing_queue_size = int(kafka.get("processing_queue_size", 1))
    if processing_queue_size < 1:
        raise ValueError("kafka.processing_queue_size must be a positive integer")
    report_workers = int(kafka.get("report_workers", 4))
    if report_workers < 1:
        raise ValueError("kafka.report_workers must be a positive integer")
    llm_max_concurrent_requests = int(llm.get("max_concurrent_requests", 1))
    if llm_max_concurrent_requests < 1:
        raise ValueError("llm.max_concurrent_requests must be a positive integer")
    event_store_cache_ttl_seconds = float(event_store.get("cache_ttl_seconds", 5.0))
    if event_store_cache_ttl_seconds < 0:
        raise ValueError("event_store.cache_ttl_seconds must be zero or positive")

    default_config_dir = config_dir(env)
    return XAIConfig(
        uc=str(merged.get("uc", "UC5")),
        instance=str(merged.get("instance", "local")),
        mode=mode,
        related_window_seconds=float(merged.get("related_window_seconds", 300)),
        related_alert_limit=related_alert_limit,
        report_max_bytes=report_max_bytes,
        llm=LLMConfig(
            base_url=str(llm.get("base_url", "http://127.0.0.1:8801/v1")).rstrip("/"),
            model=str(llm.get("model", "montimage-dgx-spark")),
            timeout_seconds=float(llm.get("timeout_seconds", 10)),
            allow_external=_bool(llm.get("allow_external", False)),
            anonymize_external=_bool(llm.get("anonymize_external", False)),
            max_concurrent_requests=llm_max_concurrent_requests,
            allowed_onprem_endpoints=_validate_allowed_onprem_endpoints(
                llm.get("allowed_onprem_endpoints", [])
            ),
        ),
        kafka=KafkaConfig(
            bootstrap_servers=str(kafka.get("bootstrap_servers", "")),
            rule_alerts_topic=str(kafka.get("rule_alerts_topic", "secanod.int.rule-alerts")),
            detections_topic=str(kafka.get("detections_topic", "secanod.int.detections")),
            xai_topic=str(kafka.get("xai_topic", "secanod.int.xai")),
            group_id=str(kafka.get("group_id", "secanod-xai")),
            processing_queue_size=processing_queue_size,
            report_workers=report_workers,
        ),
        event_store=EventStoreConfig(
            base_url=str(event_store.get("base_url", "")).rstrip("/"),
            timeout_seconds=float(event_store.get("timeout_seconds", 5)),
            history_limit=int(event_store.get("history_limit", 50)),
            cache_ttl_seconds=event_store_cache_ttl_seconds,
        ),
        rule_catalogue_path=Path(env.get("XAI_RULE_CATALOGUE", default_config_dir / "rule-catalogue.yaml")),
        element_policy_path=Path(env.get("XAI_ELEMENT_POLICY", default_config_dir / "element-policy.yaml")),
        playbook_catalogue_path=Path(
            env.get("XAI_PLAYBOOK_CATALOGUE", default_config_dir / "playbook-catalogue.yaml")
        ),
    )
