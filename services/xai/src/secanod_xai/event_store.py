from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx
from jsonschema.exceptions import ValidationError

from .intake import parse_detection, parse_stix_rule_alert
from .models import Alert, AlertKind


class EventStoreError(RuntimeError):
    pass


@dataclass(frozen=True)
class EventStoreHistory:
    alerts: tuple[Alert, ...]
    total: int


@dataclass(frozen=True)
class EventStoreConfig:
    base_url: str
    timeout_seconds: float
    history_limit: int
    cache_ttl_seconds: float = 5.0


EntityCacheEntry = tuple[float, list[tuple[float, dict[str, Any]]]]


class EventStoreClient:
    """Read-only client for the documented secAnoD Event Store API."""

    def __init__(self, config: EventStoreConfig, client: httpx.Client | None = None):
        self.config = config
        self._client = client
        self._cache_lock = threading.Lock()
        self._entity_cache: OrderedDict[tuple[object, ...], EntityCacheEntry] = OrderedDict()

    def _get(self, path: str, params: dict[str, Any] | None = None, allow_not_found: bool = False) -> Any:
        try:
            if self._client is not None:
                response = self._client.get(path, params=params)
            else:
                response = httpx.get(
                    f"{self.config.base_url.rstrip('/')}{path}",
                    params=params,
                    timeout=self.config.timeout_seconds,
                )
        except httpx.HTTPError as exc:
            raise EventStoreError(f"Event Store request failed: {exc}") from exc
        if allow_not_found and response.status_code == 404:
            return None
        if response.status_code >= 400:
            raise EventStoreError(f"Event Store HTTP {response.status_code} for {path}")
        try:
            return response.json()
        except ValueError as exc:
            raise EventStoreError(f"Event Store returned non-JSON output for {path}") from exc

    @staticmethod
    def _items(body: Any, path: str) -> list[dict[str, Any]]:
        if not isinstance(body, dict) or not isinstance(body.get("items"), list):
            raise EventStoreError(f"Event Store response for {path} has no items list")
        return [item for item in body["items"] if isinstance(item, dict)]

    @staticmethod
    def _stored_rule_alert(record: dict[str, Any]) -> Alert:
        try:
            bundle = record["bundle"]
            uc = str(record["uc"])
        except (KeyError, TypeError) as exc:
            raise EventStoreError("stored alert misses bundle or uc") from exc
        try:
            return parse_stix_rule_alert(bundle, uc)
        except (ValidationError, ValueError, TypeError, KeyError) as exc:
            raise EventStoreError(f"stored alert {record.get('stixId', '<unknown>')} is malformed") from exc

    @staticmethod
    def _stored_detection(record: dict[str, Any]) -> Alert:
        try:
            payload = record["payload"]
            if not isinstance(payload, dict):
                raise EventStoreError("stored detection payload is malformed")
            timestamp = str(record["timestamp"])
            event_id = str(record.get("eventId") or f"stored-{payload['detectionId']}")
        except (KeyError, TypeError) as exc:
            raise EventStoreError("stored detection misses timestamp or payload") from exc
        envelope = {
            "eventId": event_id,
            "eventType": "AnomalyClassified",
            "eventSource": "secanod.llm-engine.stored",
            "timestamp": timestamp,
            "specVersion": "1.0",
            "payload": payload,
        }
        try:
            return parse_detection(envelope)
        except (ValidationError, ValueError, TypeError, KeyError) as exc:
            raise EventStoreError(
                f"stored detection {payload.get('detectionId', '<unknown>')} is malformed"
            ) from exc

    def _stored_alert_by_id(self, alert_id: str) -> Alert | None:
        path = f"/v1/alerts/{quote(alert_id, safe='')}"
        record = self._get(path, allow_not_found=True)
        if record is None:
            return None
        if not isinstance(record, dict):
            raise EventStoreError(f"Event Store response for {path} is not an object")
        return self._stored_rule_alert(record)

    @staticmethod
    def _record_epoch(record: dict[str, Any]) -> float | None:
        value = record.get("timestamp")
        if not isinstance(value, str):
            return None
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None

    @staticmethod
    def _iso(epoch: float) -> str:
        return datetime.fromtimestamp(epoch, UTC).isoformat().replace("+00:00", "Z")

    def _entity_records(
        self,
        path: str,
        entity: str,
        start: str,
        end: str,
        uc: str,
        center_epoch: float,
        window: int,
    ) -> list[dict[str, Any]]:
        exact_params = {
            "entity": entity,
            "from": start,
            "to": end,
            "uc": uc,
            "limit": self.config.history_limit,
        }

        def exact() -> list[dict[str, Any]]:
            return self._items(self._get(path, params=exact_params), path)

        if self.config.cache_ttl_seconds == 0:
            return exact()
        width = max(1.0, float(window))
        block_index = int(center_epoch // width)
        block_start = block_index * width
        key = (path, entity, uc, width, block_index)
        now = time.monotonic()
        start_epoch = datetime.fromisoformat(start.replace("Z", "+00:00")).timestamp()
        end_epoch = datetime.fromisoformat(end.replace("Z", "+00:00")).timestamp()
        with self._cache_lock:
            cached = self._entity_cache.get(key)
            if cached is not None and now - cached[0] <= self.config.cache_ttl_seconds:
                self._entity_cache.move_to_end(key)
                return [record for timestamp, record in cached[1] if start_epoch <= timestamp <= end_epoch]

        superset_params = dict(exact_params)
        superset_params["from"] = self._iso(block_start - width)
        superset_params["to"] = self._iso(block_start + 2 * width)
        records = self._items(self._get(path, params=superset_params), path)
        if len(records) >= self.config.history_limit:
            return exact()
        stamped = [
            (timestamp, record) for record in records if (timestamp := self._record_epoch(record)) is not None
        ]
        if len(stamped) != len(records):
            return exact()
        with self._cache_lock:
            self._entity_cache[key] = (now, stamped)
            self._entity_cache.move_to_end(key)
            while self._entity_cache:
                oldest_key, (fetched_at, _) = next(iter(self._entity_cache.items()))
                if now - fetched_at <= self.config.cache_ttl_seconds:
                    break
                self._entity_cache.pop(oldest_key)
        return [record for timestamp, record in stamped if start_epoch <= timestamp <= end_epoch]

    @staticmethod
    def _entities(alert: Alert) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(value for value in (alert.source_ip, alert.destination_ip, alert.asset_id) if value)
        )

    def history(self, alert: Alert, window_seconds: float) -> tuple[Alert, ...]:
        """Return deduplicated stored alerts/detections correlated with ``alert``."""
        return self.history_result(alert, window_seconds).alerts

    def history_result(
        self,
        alert: Alert,
        window_seconds: float,
        related_limit: int | None = None,
    ) -> EventStoreHistory:
        """Return correlated stored alerts and the best total count the API exposed.

        Rule-alert correlation uses the documented ``/v1/related`` endpoint when the
        source alert is already stored, then the documented time/entity searches so
        a race between the Event Store and XAI consumers does not empty element (4).
        ``limit`` is forwarded when supplied; Event Store versions before the bounded
        endpoint may ignore it, so callers still apply their own embedding cap.
        """
        if related_limit is not None and related_limit < 1:
            raise ValueError("related_limit must be a positive integer")
        found: dict[str, Alert] = {}
        window = max(1, int(window_seconds))
        related_total = 0

        if alert.kind == AlertKind.RULE_ALERT:
            related_path = f"/v1/related/{quote(alert.alert_id, safe='')}"
            params: dict[str, Any] = {"window": window}
            if related_limit is not None:
                params["limit"] = related_limit
            related_body = self._get(related_path, params=params, allow_not_found=True)
            if related_body is not None:
                records = self._items(related_body, related_path)
                total = related_body.get("total") if isinstance(related_body, dict) else None
                count = related_body.get("count") if isinstance(related_body, dict) else None
                if type(total) is int and total >= 0:
                    related_total = max(total, len(records))
                elif type(count) is int and count >= 0:
                    related_total = max(count, len(records))
                else:
                    related_total = len(records)
                for record in records:
                    stored = self._stored_rule_alert(record)
                    if stored.alert_id != alert.alert_id:
                        found[stored.alert_id] = stored

        if alert.kind == AlertKind.DETECTION:
            for linked_id in alert.related_alert_ids:
                stored = self._stored_alert_by_id(linked_id)
                if stored is not None and stored.alert_id != alert.alert_id:
                    found[stored.alert_id] = stored

        if alert.timestamp is not None:
            center = datetime.fromtimestamp(alert.timestamp, UTC)
            start = (center - timedelta(seconds=window_seconds)).isoformat().replace("+00:00", "Z")
            end = (center + timedelta(seconds=window_seconds)).isoformat().replace("+00:00", "Z")
            for entity in self._entities(alert):
                for path, parser in (
                    ("/v1/alerts", self._stored_rule_alert),
                    ("/v1/detections", self._stored_detection),
                ):
                    records = self._entity_records(
                        path,
                        entity,
                        start,
                        end,
                        alert.uc,
                        alert.timestamp,
                        window_seconds,
                    )
                    for record in records:
                        stored = parser(record)
                        if stored.alert_id != alert.alert_id:
                            found[stored.alert_id] = stored

        alerts = tuple(
            sorted(
                found.values(), key=lambda item: (item.timestamp is None, item.timestamp or 0, item.alert_id)
            )
        )
        return EventStoreHistory(alerts=alerts, total=max(len(alerts), related_total))
