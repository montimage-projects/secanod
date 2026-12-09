"""Volatile XAI report index fed by the ``secanod.int.xai`` topic."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections import OrderedDict
from typing import Any

from secanod_api_gateway.config import GatewayConfig
from secanod_api_gateway.kafka import create_consumer

logger = logging.getLogger(__name__)

REPORT_ID_RE = re.compile(r"^report--[0-9a-f]{40}$")


class XaiContractError(ValueError):
    """Raised when a message is not a secAnoD XAI report envelope."""


def parse_xai_report(raw: bytes | str, expected_uc: str) -> dict[str, Any] | None:
    """Parse one XAI report envelope, returning ``None`` for another UC."""

    try:
        value = json.loads(raw)
    except (TypeError, ValueError, RecursionError) as exc:
        raise XaiContractError(f"message is not JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise XaiContractError("XAI report envelope must be an object")
    for key in ("eventId", "eventType", "eventSource", "timestamp", "specVersion", "payload"):
        if key not in value:
            raise XaiContractError(f"XAI report envelope misses {key}")
    if value["eventType"] != "XaiReportGenerated":
        raise XaiContractError("XAI report eventType is not XaiReportGenerated")
    if value["specVersion"] != "1.0":
        raise XaiContractError("XAI report specVersion is not 1.0")
    if not isinstance(value["eventId"], str) or not value["eventId"]:
        raise XaiContractError("XAI report eventId must be a non-empty string")
    if not isinstance(value["eventSource"], str) or not value["eventSource"].startswith("secanod.xai."):
        raise XaiContractError("XAI report eventSource must be a secanod.xai source")
    if not isinstance(value["timestamp"], str) or not value["timestamp"]:
        raise XaiContractError("XAI report timestamp must be a non-empty string")

    payload = value["payload"]
    if not isinstance(payload, dict):
        raise XaiContractError("XAI report payload must be an object")
    required = ("reportId", "alertRef", "uc")
    missing = [key for key in required if key not in payload]
    if missing:
        raise XaiContractError(f"XAI report payload misses {', '.join(missing)}")
    if not isinstance(payload["reportId"], str) or not REPORT_ID_RE.fullmatch(payload["reportId"]):
        raise XaiContractError("XAI report reportId does not match report--<40 lowercase hex digits>")
    if not isinstance(payload["alertRef"], str) or not payload["alertRef"]:
        raise XaiContractError("XAI report alertRef must be a non-empty string")
    if payload["uc"] != expected_uc:
        return None
    return value


class XaiReportIndex:
    """Kafka consumer plus in-memory indexes for reports already published by secAnoD XAI."""

    def __init__(self, config: GatewayConfig):
        self.config = config
        self.stopped = asyncio.Event()
        self._by_report: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._report_by_alert: dict[str, str] = {}

    async def stop(self) -> None:
        self.stopped.set()

    def add(self, raw: bytes | str) -> bool:
        envelope = parse_xai_report(raw, self.config.uc)
        if envelope is None:
            return False
        payload = envelope["payload"]
        report_id = payload["reportId"]
        alert_ref = payload["alertRef"]
        self._by_report[report_id] = envelope
        self._by_report.move_to_end(report_id)
        self._report_by_alert[alert_ref] = report_id
        while len(self._by_report) > self.config.xai.max_entries:
            evicted_id, _ = self._by_report.popitem(last=False)
            for alert, current_id in list(self._report_by_alert.items()):
                if current_id == evicted_id:
                    del self._report_by_alert[alert]
        return True

    def get(self, report_id: str) -> dict[str, Any] | None:
        return self._by_report.get(report_id)

    def for_alert(self, alert_id: str) -> dict[str, Any] | None:
        report_id = self._report_by_alert.get(alert_id)
        return self._by_report.get(report_id) if report_id is not None else None

    async def run(self) -> None:
        while not self.stopped.is_set():
            consumer = None
            try:
                consumer = create_consumer(
                    self.config,
                    self.config.xai.topic,
                    None,
                    enable_auto_commit=False,
                )
                await consumer.start()
                logger.info("xai report index started: %s", self.config.xai.topic)
                async for message in consumer:
                    if self.stopped.is_set():
                        break
                    try:
                        self.add(message.value)
                    except XaiContractError as exc:
                        logger.warning("dropping malformed XAI report: %s", exc)
            except asyncio.CancelledError:
                raise
            except Exception:
                if not self.stopped.is_set():
                    logger.exception("xai report index error; retrying")
                    try:
                        await asyncio.wait_for(self.stopped.wait(), timeout=1.0)
                    except TimeoutError:
                        pass
            finally:
                if consumer is not None:
                    try:
                        await consumer.stop()
                    except Exception:
                        logger.debug("xai consumer close failed", exc_info=True)
