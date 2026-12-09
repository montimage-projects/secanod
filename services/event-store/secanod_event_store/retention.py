"""Operator-configured retention policy for event-store rows."""

import json
from dataclasses import dataclass
from typing import Any

from .models import DATA_CLASSES

WILDCARD = "*"
RETENTION_TABLES = (
    "alerts",
    "detections",
    "windows",
    "baselines",
    "xai_reports",
    "feedback",
    "training_samples",
    "audit",
)
MAX_RETENTION_RULES = 100
MAX_TTL_SECONDS = 10**12


class RetentionConfigError(ValueError):
    """The retention policy environment value is not usable."""


@dataclass(frozen=True)
class RetentionRule:
    ttl_seconds: int
    table: str = WILDCARD
    uc: str = WILDCARD
    data_class: str = WILDCARD
    position: int = 0

    @property
    def specificity(self) -> int:
        return sum(value != WILDCARD for value in (self.table, self.uc, self.data_class))


@dataclass(frozen=True)
class RetentionPolicy:
    rules: tuple[RetentionRule, ...] = ()


def _text(value: Any, field: str, allow_wildcard: bool = False) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RetentionConfigError(f"retention rule {field} must be a non-empty string")
    if value == WILDCARD:
        if allow_wildcard:
            return value
        raise RetentionConfigError(f"retention rule {field} must not be {WILDCARD}")
    return value


def parse_retention_policy(raw: str | None) -> RetentionPolicy:
    """Parse SECANOD_RETENTION_POLICY as a JSON list of TTL rules.

    Each rule is {"table", "uc", "dataClass", "ttlSeconds"}. table, uc and
    dataClass default to "*" and exact fields win over wildcards; a later rule
    wins a same-specificity tie. Durations are operator supplied: this parser
    intentionally provides no retention duration of its own.
    """
    if raw is None or not raw.strip():
        return RetentionPolicy()
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RetentionConfigError("SECANOD_RETENTION_POLICY is not valid JSON") from exc
    if not isinstance(value, list):
        raise RetentionConfigError("SECANOD_RETENTION_POLICY must be a JSON list")
    if len(value) > MAX_RETENTION_RULES:
        raise RetentionConfigError(f"SECANOD_RETENTION_POLICY accepts at most {MAX_RETENTION_RULES} rules")

    rules = []
    allowed = {"table", "uc", "dataClass", "ttlSeconds"}
    for position, item in enumerate(value):
        if not isinstance(item, dict):
            raise RetentionConfigError("each retention rule must be an object")
        unknown = sorted(set(item) - allowed)
        if unknown:
            raise RetentionConfigError(f"retention rule has unknown keys: {', '.join(unknown)}")
        ttl = item.get("ttlSeconds")
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0 or ttl > MAX_TTL_SECONDS:
            raise RetentionConfigError(
                "retention rule ttlSeconds must be a positive integer no larger than 10**12"
            )
        table = _text(item.get("table", WILDCARD), "table", allow_wildcard=True)
        if table != WILDCARD and table not in RETENTION_TABLES:
            raise RetentionConfigError(f"retention rule table must be one of {', '.join(RETENTION_TABLES)}")
        uc = _text(item.get("uc", WILDCARD), "uc", allow_wildcard=True)
        data_class = _text(item.get("dataClass", WILDCARD), "dataClass", allow_wildcard=True)
        if data_class != WILDCARD and data_class not in DATA_CLASSES:
            raise RetentionConfigError("retention rule dataClass must be public, internal or sensitive")
        rules.append(
            RetentionRule(
                ttl_seconds=ttl,
                table=table,
                uc=uc,
                data_class=data_class,
                position=position,
            )
        )
    return RetentionPolicy(tuple(rules))


def applicable_rules(policy: RetentionPolicy, table: str) -> tuple[RetentionRule, ...]:
    """Rules applying to one table in precedence order."""
    matching = [rule for rule in policy.rules if rule.table in {WILDCARD, table}]
    return tuple(sorted(matching, key=lambda rule: (-rule.specificity, -rule.position)))
