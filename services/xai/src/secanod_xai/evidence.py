from __future__ import annotations

import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from .event_store import EventStoreClient, EventStoreError
from .models import Alert, AlertKind, EvidenceBundle, EvidenceItem


class RuleCatalogue:
    def __init__(self, path: str | Path):
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        self._rules = {str(key): value for key, value in (data.get("rules") or {}).items()}
        self._unknown = dict(self._rules.get("unknown", {}))

    def get(self, rule_id: str | None) -> dict[str, Any]:
        if rule_id is not None and str(rule_id) in self._rules:
            return dict(self._rules[str(rule_id)])
        return dict(self._unknown)


class InMemoryAlertIndex:
    def __init__(self, alerts: Iterable[Alert] = ()):
        self._alerts: dict[str, Alert] = {}
        self._sequences: dict[str, int] = {}
        self._lock = threading.RLock()
        for alert in alerts:
            self.add(alert)

    def add(self, alert: Alert, sequence: int | None = None) -> None:
        with self._lock:
            self._alerts.setdefault(alert.alert_id, alert)
            if sequence is not None:
                self._sequences.setdefault(alert.alert_id, sequence)

    def get(self, alert_id: str) -> Alert | None:
        with self._lock:
            return self._alerts.get(alert_id)

    def all(self) -> tuple[Alert, ...]:
        with self._lock:
            return tuple(self._alerts.values())

    @staticmethod
    def _keys(alert: Alert) -> set[str]:
        return {value for value in (alert.source_ip, alert.destination_ip, alert.asset_id) if value}

    def related(
        self,
        alert: Alert,
        window_seconds: float,
        through_sequence: int | None = None,
    ) -> tuple[Alert, ...]:
        keys = self._keys(alert)
        explicitly_linked = set(alert.related_alert_ids)
        related: list[Alert] = []
        with self._lock:
            candidates = tuple(self._alerts.values())
        for candidate in candidates:
            if candidate.alert_id == alert.alert_id:
                continue
            linked = candidate.alert_id in explicitly_linked or alert.alert_id in candidate.related_alert_ids
            same_entity = bool(keys and keys.intersection(self._keys(candidate)))
            if through_sequence is not None:
                candidate_sequence = self._sequences.get(candidate.alert_id)
                if candidate_sequence is None or candidate_sequence > through_sequence:
                    continue
            in_window = True
            if alert.timestamp is not None and candidate.timestamp is not None:
                in_window = abs(alert.timestamp - candidate.timestamp) <= window_seconds
            if in_window and (linked or same_entity):
                related.append(candidate)
        return tuple(
            sorted(related, key=lambda item: (item.timestamp is None, item.timestamp or 0, item.alert_id))
        )


class SequencedAlertIndexView:
    """Input-order visibility view over a shared alert index."""

    def __init__(self, index: InMemoryAlertIndex, sequence: int):
        self._index = index
        self._sequence = sequence

    def add(self, alert: Alert) -> None:
        self._index.add(alert, sequence=self._sequence)

    def get(self, alert_id: str) -> Alert | None:
        return self._index.get(alert_id)

    def all(self) -> tuple[Alert, ...]:
        return self._index.all()

    def related(self, alert: Alert, window_seconds: float) -> tuple[Alert, ...]:
        return self._index.related(alert, window_seconds, through_sequence=self._sequence)


def _append(
    items: list[EvidenceItem],
    evidence_type: str,
    ref: str,
    summary: str,
    timestamp: float | None = None,
    attributes: dict[str, Any] | None = None,
    rule_id: str | None = None,
) -> None:
    items.append(
        EvidenceItem(
            evidence_id=f"ev-{len(items) + 1}",
            evidence_type=evidence_type,
            ref=ref,
            summary=summary,
            timestamp=timestamp,
            attributes=attributes or {},
            rule_id=rule_id,
        )
    )


def _append_alert_and_trace(
    items: list[EvidenceItem],
    alert: Alert,
    catalogue: RuleCatalogue,
    evidence_prefix: str,
) -> None:
    if alert.kind == AlertKind.RULE_ALERT:
        description = alert.rule_description or "mmt-security alert"
        _append(
            items,
            evidence_prefix,
            alert.alert_id,
            f"Rule {alert.rule_id}: {description}",
            alert.timestamp,
            {
                "priority": alert.priority,
                "verdict": alert.verdict,
                "rule_type": alert.rule_type,
                "source_ip": alert.source_ip,
                "destination_ip": alert.destination_ip,
            },
            alert.rule_id,
        )
        metadata = catalogue.get(alert.rule_id)
        if evidence_prefix == "rule-alert":
            _append(
                items,
                "rule-metadata",
                str(metadata.get("source", "rule-catalogue")),
                f"{metadata.get('meaning')} Typical cause: {metadata.get('typical_cause')}",
                None,
                {"category": metadata.get("category"), "cause_label": metadata.get("cause_label")},
                alert.rule_id,
            )
    else:
        _append(
            items,
            evidence_prefix,
            alert.alert_id,
            f"Detection {alert.alert_id}: {alert.label}",
            alert.timestamp,
            {
                "priority": alert.priority,
                "confidence": alert.confidence,
                "entity_ip": alert.source_ip,
                "asset_id": alert.asset_id,
            },
            None,
        )

    trace_type = "rule-trace" if evidence_prefix == "rule-alert" else "related-rule-trace"
    for event in alert.trace:
        _append(
            items,
            trace_type,
            alert.alert_id,
            event.description,
            event.timestamp,
            event.attributes,
            alert.rule_id,
        )

    for indicator in alert.indicators:
        attributes = {"signal": indicator.signal, "score": indicator.score, **indicator.details}
        _append(
            items,
            "indicator",
            alert.alert_id,
            f"Indicator {indicator.signal} contributed to {alert.label}",
            alert.timestamp,
            attributes,
            None,
        )


def _newest_order(alert: Alert) -> tuple[bool, float, str]:
    return (alert.timestamp is not None, alert.timestamp or 0, alert.alert_id)


class EvidenceBuilder:
    def __init__(
        self,
        catalogue: RuleCatalogue,
        window_seconds: float,
        event_store: EventStoreClient | None = None,
        related_alert_limit: int | None = None,
    ):
        if related_alert_limit is not None and related_alert_limit < 1:
            raise ValueError("related_alert_limit must be a positive integer")
        self.catalogue = catalogue
        self.window_seconds = window_seconds
        self.event_store = event_store
        self.related_alert_limit = related_alert_limit

    @staticmethod
    def _select_related_ids(
        related_objects: dict[str, Alert],
        object_ids: list[str],
        unresolved_ids: list[str],
        limit: int | None,
    ) -> tuple[str, ...]:
        all_ids = object_ids + unresolved_ids
        if limit is None or len(all_ids) <= limit:
            return tuple(all_ids)
        newest = sorted(
            (related_objects[alert_id] for alert_id in object_ids), key=_newest_order, reverse=True
        )
        selected = {item.alert_id for item in newest[:limit]}
        for ref in unresolved_ids[: max(0, limit - len(selected))]:
            selected.add(ref)
        return tuple(alert_id for alert_id in all_ids if alert_id in selected)

    def build(self, alert: Alert, index: InMemoryAlertIndex) -> EvidenceBundle:
        items: list[EvidenceItem] = []
        _append_alert_and_trace(
            items, alert, self.catalogue, "rule-alert" if alert.kind == AlertKind.RULE_ALERT else "detection"
        )

        related_objects: dict[str, Alert] = {}
        related_types: dict[str, str] = {}
        object_ids: list[str] = []
        memory_ids: list[str] = []

        def add_related(related_alert: Alert, evidence_type: str) -> None:
            if related_alert.alert_id not in related_objects:
                related_objects[related_alert.alert_id] = related_alert
                related_types[related_alert.alert_id] = evidence_type
                object_ids.append(related_alert.alert_id)

        for related_alert in index.related(alert, self.window_seconds):
            memory_ids.append(related_alert.alert_id)
            add_related(related_alert, "related-alert")

        stored_total = 0
        event_store_error: EventStoreError | None = None
        if self.event_store is not None:
            try:
                stored_history = self.event_store.history_result(
                    alert,
                    self.window_seconds,
                    related_limit=self.related_alert_limit,
                )
            except EventStoreError as exc:
                event_store_error = exc
            else:
                stored_total = stored_history.total
                for stored_alert in stored_history.alerts:
                    if stored_alert.alert_id not in memory_ids:
                        add_related(stored_alert, "stored-alert")

        unresolved_ids = [
            linked_id
            for linked_id in dict.fromkeys(alert.related_alert_ids)
            if linked_id not in related_objects
        ]
        all_ids = object_ids + unresolved_ids
        visible_total = len(all_ids)
        total_related = max(visible_total, stored_total)
        selected_ids = self._select_related_ids(
            related_objects,
            object_ids,
            unresolved_ids,
            self.related_alert_limit,
        )

        for alert_id in selected_ids:
            related_alert = related_objects.get(alert_id)
            if related_alert is not None:
                _append_alert_and_trace(items, related_alert, self.catalogue, related_types[alert_id])

        if event_store_error is not None:
            _append(
                items,
                "event-store-status",
                "event-store",
                f"Event Store history unavailable; in-memory correlation only: {event_store_error}",
                alert.timestamp,
                {"degraded": True},
                None,
            )

        for linked_id in selected_ids:
            if linked_id in unresolved_ids:
                _append(
                    items,
                    "related-alert-ref",
                    linked_id,
                    "Related alert referenced by the detection input; the alert object is not present in memory.",
                    None,
                    {},
                    None,
                )

        omitted = total_related - len(selected_ids)
        if omitted > 0:
            _append(
                items,
                "related-alerts-summary",
                "related-alerts",
                f"Correlation summary: {total_related} related alerts correlated; "
                f"{len(selected_ids)} embedded and {omitted} omitted by the configured limit.",
                alert.timestamp,
                {
                    "total": total_related,
                    "embedded": len(selected_ids),
                    "omitted": omitted,
                    "limit": self.related_alert_limit,
                },
                None,
            )

        return EvidenceBundle(items=tuple(items), related_alert_ids=selected_ids)
