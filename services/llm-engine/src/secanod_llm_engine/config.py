"""Engine configuration from YAML plus environment variables."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, get_args
from urllib.parse import urlparse

import yaml

from secanod_llm_engine.models import SignalType

DEFAULT_LLM_BASE_URL = "http://127.0.0.1:8801/v1"
DEFAULT_LLM_MODEL = "montimage-dgx-spark"
DEFAULT_SIGNAL_DETECTORS = (
    ("network_flow", "isolation_forest"),
    ("application_behavior", "isolation_forest"),
    ("rule_alert", "rule_alert"),
)
SUPPORTED_DETECTORS = {"isolation_forest", "rule_alert"}
DEFAULT_BASELINE_TRAINING_PERIOD_SECONDS = 14 * 24 * 60 * 60
DEFAULT_STREAMING_ALLOWED_LATENESS_WINDOWS = 3
VALID_SIGNAL_TYPES = frozenset(get_args(SignalType))


class ConfigurationError(ValueError):
    """Raised when the engine configuration is invalid or unsafe."""


def _parse_signal_detectors(data: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    if "signals" not in data or data["signals"] is None:
        return DEFAULT_SIGNAL_DETECTORS
    signals = data["signals"]
    if not isinstance(signals, dict) or not signals:
        raise ConfigurationError("signals must be a non-empty mapping of signal types")
    parsed: list[tuple[str, str]] = []
    for signal, spec in signals.items():
        detector = spec.get("detector") if isinstance(spec, dict) else None
        if not isinstance(signal, str) or signal not in VALID_SIGNAL_TYPES:
            raise ConfigurationError(f"unsupported signal type in profile: {signal!r}")
        if not isinstance(detector, str) or detector not in SUPPORTED_DETECTORS:
            raise ConfigurationError(f"unsupported detector for {signal}: {detector!r}")
        parsed.append((signal, detector))
    return tuple(parsed)


def _parse_scope_list(scope: dict[str, Any], key: str) -> tuple[str, ...]:
    if key not in scope or scope[key] is None:
        return ()
    value = scope[key]
    if not isinstance(value, list) or not value:
        raise ConfigurationError(f"scope.{key} must be a non-empty list of strings")
    if any(not isinstance(item, str) or not item.strip() for item in value):
        raise ConfigurationError(f"scope.{key} must be a non-empty list of strings")
    return tuple(item.strip() for item in value)


def _parse_scope(data: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    raw = data.get("scope", {})
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigurationError("scope must contain a mapping")
    return _parse_scope_list(raw, "protocols"), _parse_scope_list(raw, "threat_classes")


def _canonical_on_prem_allowlist_entry(entry: str, source: str) -> str:
    value = entry.strip()
    try:
        network = ipaddress.ip_network(value, strict="/" in value)
    except ValueError:
        host = value.lower().rstrip(".")
        labels = host.split(".")
        valid_host = all(
            0 < len(label) <= 63
            and label[0].isalnum()
            and label[-1].isalnum()
            and all(
                character.isascii() and (character.isalnum() or character == "-")
                for character in label
            )
            for label in labels
        )
        if not valid_host or len(host) > 253:
            raise ConfigurationError(
                f"{source} entries must be valid CIDRs, IP addresses, or exact hostnames"
            ) from None
        return host
    return str(network)


def _validated_on_prem_allowlist(entries: Any) -> tuple[str, ...]:
    if not isinstance(entries, tuple) or any(
        not isinstance(entry, str) or not entry.strip() for entry in entries
    ):
        raise ConfigurationError("llm.on_prem_allowlist must be a tuple of non-empty strings")
    return tuple(
        _canonical_on_prem_allowlist_entry(entry, "llm.on_prem_allowlist") for entry in entries
    )


def _parse_on_prem_allowlist(value: Any, source: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        if not value.strip():
            return ()
        items: list[Any] = [item.strip() for item in value.split(",")]
    elif isinstance(value, list):
        items = value
    else:
        raise ConfigurationError(f"{source} must be a list of CIDRs or exact hostnames")
    if any(not isinstance(item, str) or not item.strip() for item in items):
        raise ConfigurationError(f"{source} must contain only non-empty strings")
    return tuple(_canonical_on_prem_allowlist_entry(item, source) for item in items)


@dataclass(frozen=True)
class EngineConfig:
    uc: str = "UC5"
    instance: str = "poc"
    profile: str = "central"
    dataset_classification: str = "public"
    window_seconds: int = 10
    window_step_seconds: int = 10
    min_independent_indicators: int = 2
    signal_detectors: tuple[tuple[str, str], ...] = DEFAULT_SIGNAL_DETECTORS
    scope_protocols: tuple[str, ...] = ()
    scope_threat_classes: tuple[str, ...] = ()
    llm_base_url: str = DEFAULT_LLM_BASE_URL
    llm_model: str = DEFAULT_LLM_MODEL
    llm_timeout_seconds: float = 30.0
    allow_external_llm: bool = False
    llm_on_prem_allowlist: tuple[str, ...] = ()
    event_store_url: str | None = None
    event_store_timeout_seconds: float = 10.0
    baseline_training_period_seconds: int = DEFAULT_BASELINE_TRAINING_PERIOD_SECONDS

    @classmethod
    def from_file(cls, path: str | Path | None = None) -> EngineConfig:
        data: dict[str, Any] = {}
        if path is not None:
            with Path(path).open(encoding="utf-8") as handle:
                loaded = yaml.safe_load(handle) or {}
            if not isinstance(loaded, dict):
                raise ConfigurationError("profile YAML must contain a mapping")
            data = loaded
        window = data.get("window", {})
        correlation = data.get("correlation", {})
        llm = data.get("llm", {})
        event_store = data.get("event_store", {})
        baseline = data.get("baseline", {})
        for section_name, section in (
            ("window", window),
            ("correlation", correlation),
            ("llm", llm),
            ("event_store", event_store),
            ("baseline", baseline),
        ):
            if not isinstance(section, dict):
                raise ConfigurationError(f"profile {section_name} section must contain a mapping")
        scope_protocols, scope_threat_classes = _parse_scope(data)
        env = os.environ
        on_prem_allowlist = env.get("LLM_ON_PREM_ALLOWLIST")
        on_prem_allowlist_source = "LLM_ON_PREM_ALLOWLIST"
        if on_prem_allowlist is None:
            on_prem_allowlist = llm.get("on_prem_allowlist")
            on_prem_allowlist_source = "llm.on_prem_allowlist"
        config = cls(
            uc=str(data.get("uc", "UC5")),
            instance=env.get("SECANOD_INSTANCE", "poc"),
            profile=env.get("PROFILE", str(data.get("profile", "central"))),
            dataset_classification=env.get(
                "SECANOD_DATASET_CLASSIFICATION", str(data.get("dataset_classification", "public"))
            ),
            window_seconds=int(env.get("SECANOD_WINDOW_SECONDS", window.get("seconds", 10))),
            window_step_seconds=int(
                env.get("SECANOD_WINDOW_STEP_SECONDS", window.get("step_seconds", 10))
            ),
            min_independent_indicators=int(
                env.get(
                    "SECANOD_MIN_INDEPENDENT_INDICATORS",
                    correlation.get("min_independent_indicators", 2),
                )
            ),
            signal_detectors=_parse_signal_detectors(data),
            scope_protocols=scope_protocols,
            scope_threat_classes=scope_threat_classes,
            llm_base_url=env.get("LLM_BASE_URL", DEFAULT_LLM_BASE_URL).rstrip("/"),
            llm_model=env.get("LLM_MODEL", DEFAULT_LLM_MODEL),
            llm_timeout_seconds=float(env.get("LLM_TIMEOUT_SECONDS", "30")),
            allow_external_llm=env.get("ALLOW_EXTERNAL_LLM", "false").lower() == "true",
            llm_on_prem_allowlist=_parse_on_prem_allowlist(
                on_prem_allowlist, on_prem_allowlist_source
            ),
            event_store_url=(env.get("SECANOD_EVENT_STORE_URL") or event_store.get("url") or None),
            event_store_timeout_seconds=float(
                env.get(
                    "SECANOD_EVENT_STORE_TIMEOUT_SECONDS", event_store.get("timeout_seconds", 10)
                )
            ),
            baseline_training_period_seconds=int(
                env.get(
                    "SECANOD_BASELINE_TRAINING_PERIOD_SECONDS",
                    baseline.get(
                        "initial_training_period_seconds",
                        DEFAULT_BASELINE_TRAINING_PERIOD_SECONDS,
                    ),
                )
            ),
        )
        config.validate()
        return config

    def validate(self) -> None:
        if self.profile != "central":
            raise ConfigurationError("the P1 POC implements only PROFILE=central")
        if self.window_seconds <= 0 or self.window_step_seconds <= 0:
            raise ConfigurationError("window lengths must be positive")
        if self.window_step_seconds > self.window_seconds:
            raise ConfigurationError("window step must not exceed the window length")
        if self.event_store_url is not None:
            parsed = urlparse(self.event_store_url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ConfigurationError("event_store.url must be an absolute http or https URL")
            if self.dataset_classification not in {"public", "internal"}:
                raise ConfigurationError(
                    "Event Store adaptive baselines require a public or internal "
                    "dataset classification"
                )
        if self.event_store_timeout_seconds <= 0:
            raise ConfigurationError("event_store.timeout_seconds must be positive")
        if self.baseline_training_period_seconds <= 0:
            raise ConfigurationError("baseline.initial_training_period_seconds must be positive")
        if self.min_independent_indicators < 2:
            raise ConfigurationError("secAnoD-01 AC3 requires at least 2 independent indicators")
        if not self.signal_detectors:
            raise ConfigurationError("at least one signal type must be configured")
        for signal, detector in self.signal_detectors:
            if signal not in VALID_SIGNAL_TYPES:
                raise ConfigurationError(f"unsupported signal type in profile: {signal!r}")
            if detector not in SUPPORTED_DETECTORS:
                raise ConfigurationError(f"unsupported detector for {signal}: {detector!r}")
        for values, name in (
            (self.scope_protocols, "scope.protocols"),
            (self.scope_threat_classes, "scope.threat_classes"),
        ):
            if any(not isinstance(item, str) or not item.strip() for item in values):
                raise ConfigurationError(f"{name} must contain only non-empty strings")
        _validated_on_prem_allowlist(self.llm_on_prem_allowlist)

    @property
    def scoped_signal_types(self) -> tuple[str, ...]:
        return tuple(signal for signal, _detector in self.signal_detectors)

    def detector_signals(self, detector: str) -> tuple[str, ...]:
        return tuple(signal for signal, item in self.signal_detectors if item == detector)

    @property
    def event_source(self) -> str:
        return f"secanod.llm-engine.{self.instance}"

    def assert_llm_allowed(self) -> None:
        """Enforce the secAnoD-06 external-endpoint boundary."""
        host = urlparse(self.llm_base_url).hostname
        if not host:
            raise ConfigurationError("LLM_BASE_URL has no host")
        external = True
        ip = None
        try:
            ip = ipaddress.ip_address(host)
            external = not (ip.is_loopback or ip.is_private)
        except ValueError:
            external = host not in {"localhost", "localhost.localdomain"}
        if self._host_in_on_prem_allowlist(host, ip):
            external = False
        if external and not (self.allow_external_llm and self.dataset_classification == "public"):
            raise ConfigurationError(
                "external LLM endpoint refused: set ALLOW_EXTERNAL_LLM=true and tag the "
                "dataset public, or use an on-premises endpoint"
            )

    def _host_in_on_prem_allowlist(
        self, host: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    ) -> bool:
        normalized_host = host.lower().rstrip(".")
        for entry in _validated_on_prem_allowlist(self.llm_on_prem_allowlist):
            try:
                network = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                if normalized_host == entry:
                    return True
            else:
                if ip is not None and ip in network:
                    return True
        return False
