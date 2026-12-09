"""secAnoD-09 scope enforcement for per-UC detection boundaries."""

from __future__ import annotations

import re
from typing import Any

from secanod_llm_engine.config import EngineConfig
from secanod_llm_engine.labels import canonicalize_label, configured_threat_labels
from secanod_llm_engine.models import LLMAssessment, NormalizedEvent


def _token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def _token_in_text(token: str, text: str) -> bool:
    return f"_{token}_" in f"_{text}_"


def event_protocols(event: NormalizedEvent) -> set[str]:
    protocols: set[str] = set()
    explicit = event.attributes.get("protocol")
    if isinstance(explicit, str) and explicit.strip():
        protocols.add(explicit.strip())
    for key in event.attributes:
        prefix = key.split(".", 1)[0]
        if prefix.isupper():
            protocols.add(prefix)
    if any(key.startswith("flow_total_ocpp16_") for key in event.attributes):
        protocols.add("OCPP_EXAMPLE")
    return protocols


class ScopePolicy:
    """Precomputed scope matcher for one engine configuration."""

    def __init__(self, config: EngineConfig):
        self.uc = config.uc
        self.signal_types = frozenset(config.scoped_signal_types)
        self.protocols = frozenset(_token(item) for item in config.scope_protocols)
        self.threat_classes = configured_threat_labels(config.scope_threat_classes)

    def threat_matches(self, value: str) -> bool:
        normalized = canonicalize_label(value, self.threat_classes).canonical
        return any(_token_in_text(item, normalized) for item in self.threat_classes)

    def event_in_scope(self, event: NormalizedEvent) -> bool:
        if event.uc != self.uc:
            return False
        if event.signal_type not in self.signal_types:
            return False
        if self.protocols:
            protocols = {_token(item) for item in event_protocols(event)}
            if not protocols.intersection(self.protocols):
                return False
        threat_class: Any = event.attributes.get("threat_class")
        return not (
            self.threat_classes
            and isinstance(threat_class, str)
            and threat_class.strip()
            and not self.threat_matches(threat_class)
        )

    def assessment_in_scope(self, assessment: LLMAssessment) -> bool:
        return not self.threat_classes or self.threat_matches(assessment.label)
