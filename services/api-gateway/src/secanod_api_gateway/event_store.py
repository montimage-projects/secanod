"""Client for the Event Store API contract used by the Gateway API."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from secanod_api_gateway.feedback import validate_feedback_summary


class EventStoreError(RuntimeError):
    pass


class AlertNotFoundError(EventStoreError):
    pass


class EventStoreValidationError(EventStoreError):
    pass


class EventStoreClient:
    def __init__(self, base_url: str, timeout_seconds: float):
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        clean_params = {key: value for key, value in (params or {}).items() if value not in (None, "")}
        try:
            async with httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout_seconds) as client:
                response = await client.get(path, params=clean_params)
        except httpx.HTTPError as exc:
            raise EventStoreError(f"event store unavailable: {exc}") from exc
        if response.status_code == 404:
            raise AlertNotFoundError(path)
        if response.status_code >= 400:
            raise EventStoreError(f"event store returned HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError as exc:
            raise EventStoreError("event store returned non-JSON data") from exc

    async def _post(self, path: str, body: dict[str, Any]) -> Any:
        try:
            async with httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout_seconds) as client:
                response = await client.post(path, json=body)
        except httpx.HTTPError as exc:
            raise EventStoreError(f"event store unavailable: {exc}") from exc
        if response.status_code == 422:
            detail = "feedback rejected"
            try:
                data = response.json()
                if isinstance(data, dict) and data.get("detail") is not None:
                    detail = str(data["detail"])
            except ValueError:
                if response.text.strip():
                    detail = response.text.strip()
            raise EventStoreValidationError(detail)
        if response.status_code >= 400:
            raise EventStoreError(f"event store returned HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError as exc:
            raise EventStoreError("event store returned non-JSON data") from exc

    async def list_alerts(self, **filters: Any) -> dict[str, Any]:
        data = await self._get("/v1/alerts", filters)
        if not isinstance(data, dict) or not isinstance(data.get("items"), list):
            raise EventStoreError("event store /v1/alerts response must be an object with an items list")
        return data

    async def get_alert(self, stix_id: str) -> dict[str, Any]:
        data = await self._get(f"/v1/alerts/{stix_id}")
        if not isinstance(data, dict):
            raise EventStoreError("event store alert response must be an object")
        return data

    async def stats(self, **params: Any) -> dict[str, Any]:
        data = await self._get("/v1/stats", params)
        if not isinstance(data, dict):
            raise EventStoreError("event store /v1/stats response must be an object")
        return data

    async def submit_feedback(self, envelope: dict[str, Any]) -> dict[str, Any]:
        data = await self._post("/v1/feedback", envelope)
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("feedbackId"), str)
            or type(data.get("written")) is not int
            or data.get("written") not in (0, 1)
            or not isinstance(data.get("duplicate"), bool)
        ):
            raise EventStoreError(
                "event store /v1/feedback response must contain feedbackId, written 0 or 1, and duplicate"
            )
        return data

    async def rule_feedback(self, rule_id: str, **params: Any) -> dict[str, Any]:
        data = await self._get(f"/v1/rules/{quote(rule_id, safe='')}/feedback", params)
        error = validate_feedback_summary(data, rule_id)
        if error is not None:
            raise EventStoreError(error)
        return data

    async def healthy(self) -> bool:
        try:
            await self._get("/v1/stats")
        except EventStoreError:
            return False
        return True
