from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .models import Alert

ELEMENTS = ("what", "whyItMatters", "signals", "relatedAlerts", "nextStep")


class ElementPolicy:
    def __init__(self, path: str | Path):
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        self.default = self._section(data.get("default"))
        self.by_rule_type = {
            str(key): self._section(value) for key, value in (data.get("by_rule_type") or {}).items()
        }
        self.by_priority = {
            str(key): self._section(value) for key, value in (data.get("by_priority") or {}).items()
        }
        self._validate(self.default, "default")
        for name, section in self.by_rule_type.items():
            self._validate({**self.default, **section}, f"by_rule_type.{name}")
        for name, section in self.by_priority.items():
            self._validate({**self.default, **section}, f"by_priority.{name}")
        for rule_type, rule_section in self.by_rule_type.items():
            for priority, priority_section in self.by_priority.items():
                self._validate(
                    {**self.default, **rule_section, **priority_section},
                    f"by_rule_type.{rule_type}+by_priority.{priority}",
                )

    @staticmethod
    def _section(value: Any) -> dict[str, bool]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("element policy sections must be mappings")
        unknown = set(value) - set(ELEMENTS)
        if unknown:
            raise ValueError(f"unknown element policy keys: {sorted(unknown)}")
        return {key: bool(enabled) for key, enabled in value.items()}

    @staticmethod
    def _validate(section: dict[str, bool], name: str) -> None:
        merged = {element: True for element in ELEMENTS}
        merged.update(section)
        if sum(1 for enabled in merged.values() if enabled) < 3:
            raise ValueError(f"element policy {name} enables fewer than three elements")

    def enabled(self, alert: Alert) -> dict[str, bool]:
        merged = dict(self.default)
        if alert.rule_type in self.by_rule_type:
            merged.update(self.by_rule_type[alert.rule_type])
        if alert.priority in self.by_priority:
            merged.update(self.by_priority[alert.priority])
        complete = {element: True for element in ELEMENTS}
        complete.update(merged)
        return complete
