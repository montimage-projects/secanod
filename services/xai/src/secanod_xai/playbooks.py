from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .evidence import RuleCatalogue
from .models import Alert, AlertKind


@dataclass(frozen=True)
class PlaybookEntry:
    playbook_id: str
    name: str
    techniques: tuple[str, ...]
    tactics: tuple[str, ...]
    description: str
    source_file: str


@dataclass(frozen=True)
class PlaybookMatch:
    playbook_ref: str | None
    reason_if_none: str | None
    technique: str | None = None
    playbook_name: str | None = None


class PlaybookCatalogue:
    def __init__(self, path: str | Path):
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        rows = data.get("playbooks")
        if not isinstance(rows, list) or not rows:
            raise ValueError(f"playbook catalogue must contain a non-empty playbooks list: {path}")
        entries: list[PlaybookEntry] = []
        seen: set[str] = set()
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                raise ValueError(f"playbook catalogue entry {index} must be a mapping")
            playbook_id = row.get("id")
            techniques = row.get("techniques")
            if not isinstance(playbook_id, str) or not playbook_id:
                raise ValueError(f"playbook catalogue entry {index} misses id")
            if playbook_id in seen:
                raise ValueError(f"duplicate playbook catalogue id: {playbook_id}")
            if not isinstance(techniques, list) or not all(isinstance(item, str) for item in techniques):
                raise ValueError(f"playbook catalogue entry {playbook_id} has invalid techniques")
            seen.add(playbook_id)
            entries.append(
                PlaybookEntry(
                    playbook_id=playbook_id,
                    name=str(row.get("name") or playbook_id),
                    techniques=tuple(techniques),
                    tactics=tuple(str(item) for item in row.get("tactics") or []),
                    description=str(row.get("description") or ""),
                    source_file=str(row.get("source_file") or ""),
                )
            )
        self.entries = tuple(entries)
        self.source = dict(data.get("source") or {})
        self._by_technique: dict[str, list[PlaybookEntry]] = {}
        for entry in self.entries:
            for technique in entry.techniques:
                self._by_technique.setdefault(technique, []).append(entry)

    def candidates(self, technique: str) -> tuple[PlaybookEntry, ...]:
        exact = self._by_technique.get(technique, [])
        if exact:
            return tuple(exact)
        if "." in technique:
            return tuple(self._by_technique.get(technique.split(".", 1)[0], []))
        return ()


class PlaybookMapper:
    def __init__(self, catalogue: PlaybookCatalogue, rules: RuleCatalogue):
        self.catalogue = catalogue
        self.rules = rules

    @staticmethod
    def _target(alert: Alert) -> str:
        if alert.kind == AlertKind.RULE_ALERT:
            return f"rule {alert.rule_id or 'unknown'}"
        return f"detection {alert.label or alert.alert_id}"

    def _techniques(self, alert: Alert) -> tuple[str, ...]:
        techniques = [item for item in alert.mitre if item]
        if alert.kind == AlertKind.RULE_ALERT:
            metadata: dict[str, Any] = self.rules.get(alert.rule_id)
            techniques.extend(str(item) for item in metadata.get("mitre") or [] if item)
        return tuple(dict.fromkeys(techniques))

    def map(self, alert: Alert) -> PlaybookMatch:
        techniques = self._techniques(alert)
        target = self._target(alert)
        if not techniques:
            return PlaybookMatch(
                playbook_ref=None,
                reason_if_none=f"no MITRE technique is available for {target}; secAISOAR playbook mapping is not possible",
            )
        for technique in techniques:
            candidates = self.catalogue.candidates(technique)
            if candidates:
                selected = candidates[0]
                return PlaybookMatch(
                    playbook_ref=selected.playbook_id,
                    reason_if_none=None,
                    technique=technique,
                    playbook_name=selected.name,
                )
        return PlaybookMatch(
            playbook_ref=None,
            reason_if_none=(
                f"no secAISOAR playbook covers MITRE technique(s) {', '.join(techniques)} for {target}"
            ),
        )
