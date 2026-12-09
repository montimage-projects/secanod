from __future__ import annotations

from typing import Any

from .bus import InMemoryBus


class GatewayStub:
    """Small L0 stand-in for the API Gateway report lookup contract; not the real Gateway."""

    def __init__(self, bus: InMemoryBus, xai_topic: str):
        self.bus = bus
        self.xai_topic = xai_topic
        self._by_alert: dict[str, dict[str, Any]] = {}
        self._by_report: dict[str, dict[str, Any]] = {}

    def ingest_from_bus(self) -> None:
        for message in self.bus.messages(self.xai_topic):
            payload = message["payload"]
            self._by_alert[payload["alertRef"]] = message
            self._by_report[payload["reportId"]] = message

    def get_xai_by_alert_id(self, alert_id: str) -> dict[str, Any] | None:
        self.ingest_from_bus()
        return self._by_alert.get(alert_id)

    def get_xai_by_report_id(self, report_id: str) -> dict[str, Any] | None:
        self.ingest_from_bus()
        return self._by_report.get(report_id)
