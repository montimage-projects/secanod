"""FastAPI service for the secAnoD API Gateway."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import datetime
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, Field
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from secanod_api_gateway import __version__
from secanod_api_gateway.auth import Principal, optional_read_principal, require_write_principal
from secanod_api_gateway.config import GatewayConfig, masked_config
from secanod_api_gateway.detections import DetectionCache
from secanod_api_gateway.event_store import (
    AlertNotFoundError,
    EventStoreClient,
    EventStoreError,
    EventStoreValidationError,
)
from secanod_api_gateway.feedback import (
    AlertFeedback,
    FeedbackInputError,
    FeedbackPublisher,
    FeedbackPublishError,
    FeedbackSummaryResponse,
    build_feedback_envelope,
)
from secanod_api_gateway.health import HealthPublisher
from secanod_api_gateway.relay import DetectionRelay, RuleAlertRelay
from secanod_api_gateway.xai import XaiReportIndex

logger = logging.getLogger(__name__)

FEEDBACK_BODY_MAX_BYTES = 64 * 1024


class FeedbackBodySizeLimitMiddleware:
    """Reject oversized feedback POST bodies before FastAPI parses JSON."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    def _content_length_exceeds(self, scope: Scope) -> bool:
        value = Headers(scope=scope).get("content-length")
        if value is None:
            return False
        with suppress(ValueError):
            return int(value) > self.max_bytes
        return False

    async def _reject(self, scope: Scope, receive: Receive, send: Send) -> None:
        response = JSONResponse(
            {"detail": f"feedback request body exceeds {self.max_bytes} bytes"},
            status_code=413,
            headers={"connection": "close"},
        )
        await response(scope, receive, send)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method") != "POST" or scope.get("path") != "/v1/feedback":
            await self.app(scope, receive, send)
            return

        if self._content_length_exceeds(scope):
            await self._reject(scope, receive, send)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.max_bytes:
                await self._reject(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        body_bytes = bytes(body)
        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if body_sent:
                return {"type": "http.request", "body": b"", "more_body": False}
            body_sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        await self.app(scope, replay_receive, send)


class AlertRecord(BaseModel):
    timestamp: datetime
    stix_id: str = Field(alias="stixId")
    rule_id: str = Field(alias="ruleId")
    priority: str
    src: str | None = None
    dst: str | None = None
    uc: str
    data_class: str = Field(alias="dataClass")
    bundle: dict[str, Any]
    xai_report_ref: str | None = None
    xai_report_url: str | None = None


class AlertListResponse(BaseModel):
    items: list[AlertRecord]
    count: int


class HealthResponse(BaseModel):
    status: str
    version: str
    uc: str
    enabled_sources: list[str] = Field(default_factory=list)
    rule_set_id: str | None = None
    event_store: str


class FeedbackSubmitResponse(BaseModel):
    feedbackId: str
    written: int
    duplicate: bool


def get_config(request: Request) -> GatewayConfig:
    return request.app.state.config


def get_event_store(request: Request) -> EventStoreClient:
    return request.app.state.event_store


def get_xai_index(request: Request) -> XaiReportIndex:
    return request.app.state.xai_index


def get_feedback_publisher(request: Request) -> FeedbackPublisher:
    return request.app.state.feedback_publisher


def with_xai_link(record: dict[str, Any], xai_index: XaiReportIndex) -> dict[str, Any]:
    linked = dict(record)
    stix_id = record.get("stixId")
    report = xai_index.for_alert(stix_id) if isinstance(stix_id, str) else None
    if report is not None:
        report_id = report["payload"]["reportId"]
        linked["xai_report_ref"] = report_id
        linked["xai_report_url"] = f"/v1/xai/{report_id}"
    return linked


def _event_store_error(exc: EventStoreError) -> HTTPException:
    return HTTPException(status_code=502, detail=str(exc))


def create_app(
    config: GatewayConfig,
    event_store: EventStoreClient | None = None,
    *,
    start_background: bool = True,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        tasks: list[asyncio.Task[None]] = []
        runners: list[RuleAlertRelay | DetectionRelay | HealthPublisher | XaiReportIndex] = []
        if start_background:
            health = HealthPublisher(config)
            runners.append(health)
            tasks.append(asyncio.create_task(health.run(), name="health-publisher"))
            detections = DetectionCache(config.uc) if config.detections_enabled else None
            if detections is not None:
                detection_relay = DetectionRelay(config, detections)
                runners.append(detection_relay)
                tasks.append(asyncio.create_task(detection_relay.run(), name="detection-relay"))
            if config.sources.rule_alerts.enabled:
                relay = RuleAlertRelay(config, detections=detections)
                runners.append(relay)
                tasks.append(asyncio.create_task(relay.run(), name="rule-alert-relay"))
            if config.xai.enabled:
                xai_runner = app.state.xai_index
                runners.append(xai_runner)
                tasks.append(asyncio.create_task(xai_runner.run(), name="xai-report-index"))
        try:
            yield
        finally:
            for runner in runners:
                await runner.stop()
            for task in tasks:
                task.cancel()
            for task in tasks:
                with suppress(asyncio.CancelledError):
                    await task
            await app.state.feedback_publisher.close()

    app = FastAPI(
        title="secAnoD API Gateway",
        version=__version__,
        description="Gateway for mmt-security alerts with API-key authentication and optional feedback.",
        lifespan=lifespan,
    )
    app.state.config = config
    app.state.event_store = event_store or EventStoreClient(
        config.event_store.url,
        config.event_store.timeout_seconds,
    )
    app.state.xai_index = XaiReportIndex(config)
    app.state.feedback_publisher = FeedbackPublisher(config)

    @app.get("/livez", include_in_schema=False)
    async def liveness_probe() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/v1/alerts", response_model=AlertListResponse, response_model_exclude_unset=True)
    async def list_alerts(
        request: Request,
        _principal: Annotated[Principal, Depends(optional_read_principal)],
        store: Annotated[EventStoreClient, Depends(get_event_store)],
        entity: str | None = None,
        from_time: str | None = Query(default=None, alias="from"),
        to: str | None = None,
        rule: str | None = None,
        priority: str | None = None,
        uc: str | None = None,
    ) -> dict[str, Any]:
        try:
            data = await store.list_alerts(
                entity=entity, **{"from": from_time}, to=to, rule=rule, priority=priority, uc=uc
            )
        except EventStoreError as exc:
            raise _event_store_error(exc) from exc
        xai_index = request.app.state.xai_index
        return {
            **data,
            "items": [
                with_xai_link(item, xai_index) if isinstance(item, dict) else item for item in data["items"]
            ],
        }

    @app.get("/v1/alerts/{alertId}", response_model=AlertRecord, response_model_exclude_unset=True)
    async def get_alert(
        request: Request,
        alertId: str,
        _principal: Annotated[Principal, Depends(optional_read_principal)],
        store: Annotated[EventStoreClient, Depends(get_event_store)],
    ) -> dict[str, Any]:
        try:
            record = await store.get_alert(alertId)
        except AlertNotFoundError as exc:
            raise HTTPException(status_code=404, detail="alert not found") from exc
        except EventStoreError as exc:
            raise _event_store_error(exc) from exc
        return with_xai_link(record, request.app.state.xai_index)

    @app.get("/v1/xai/{reportId}")
    async def get_xai_report(
        reportId: str,
        _principal: Annotated[Principal, Depends(optional_read_principal)],
        xai_index: Annotated[XaiReportIndex, Depends(get_xai_index)],
    ) -> dict[str, Any]:
        report = xai_index.get(reportId)
        if report is None:
            raise HTTPException(status_code=404, detail="XAI report not found")
        return report

    @app.get("/v1/stats")
    async def stats(
        _principal: Annotated[Principal, Depends(optional_read_principal)],
        store: Annotated[EventStoreClient, Depends(get_event_store)],
        bucket: str | None = None,
        group: str | None = None,
    ) -> dict[str, Any]:
        try:
            return await store.stats(bucket=bucket, group=group)
        except EventStoreError as exc:
            raise _event_store_error(exc) from exc

    @app.get("/v1/health", response_model=HealthResponse)
    async def health(
        current_config: Annotated[GatewayConfig, Depends(get_config)],
        store: Annotated[EventStoreClient, Depends(get_event_store)],
    ) -> HealthResponse:
        store_ok = await store.healthy()
        return HealthResponse(
            status="up" if store_ok else "degraded",
            version=__version__,
            uc=current_config.uc,
            enabled_sources=current_config.sources.enabled_names(),
            rule_set_id=current_config.rule_set_id,
            event_store="up" if store_ok else "unavailable",
        )

    @app.get("/v1/config")
    async def effective_config(
        _principal: Annotated[Principal, Depends(optional_read_principal)],
        current_config: Annotated[GatewayConfig, Depends(get_config)],
    ) -> dict[str, Any]:
        return masked_config(current_config)

    if config.api.feedback:
        app.add_middleware(FeedbackBodySizeLimitMiddleware, max_bytes=FEEDBACK_BODY_MAX_BYTES)

        @app.get("/v1/rules/{ruleId}/feedback", response_model=FeedbackSummaryResponse)
        async def get_rule_feedback(
            ruleId: str,
            _principal: Annotated[Principal, Depends(optional_read_principal)],
            store: Annotated[EventStoreClient, Depends(get_event_store)],
            uc: str | None = None,
            limit: int = Query(default=5, gt=0, le=100),
        ) -> dict[str, Any]:
            try:
                return await store.rule_feedback(ruleId, uc=uc, limit=limit)
            except EventStoreError as exc:
                raise _event_store_error(exc) from exc

        @app.post(
            "/v1/feedback",
            response_model=FeedbackSubmitResponse,
            responses={
                413: {
                    "description": (
                        "Feedback request body exceeds the "
                        f"{FEEDBACK_BODY_MAX_BYTES // 1024} KiB input-validation limit"
                    )
                }
            },
        )
        async def submit_feedback(
            feedback: AlertFeedback,
            _principal: Annotated[Principal, Depends(require_write_principal)],
            current_config: Annotated[GatewayConfig, Depends(get_config)],
            store: Annotated[EventStoreClient, Depends(get_event_store)],
            publisher: Annotated[FeedbackPublisher, Depends(get_feedback_publisher)],
        ) -> dict[str, Any]:
            try:
                envelope = build_feedback_envelope(feedback, current_config.uc)
            except FeedbackInputError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            try:
                result = await store.submit_feedback(envelope)
            except EventStoreValidationError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            except EventStoreError as exc:
                raise _event_store_error(exc) from exc
            try:
                await publisher.publish(envelope)
            except FeedbackPublishError as exc:
                raise HTTPException(
                    status_code=502, detail="feedback stored but publication unavailable"
                ) from exc
            return result

    @app.api_route("/v1/{path:path}", methods=["POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    async def writes_are_disabled(
        path: str,
        _principal: Annotated[Principal, Depends(require_write_principal)],
    ) -> None:
        raise HTTPException(status_code=405, detail="the POC API is read-only")

    return app
