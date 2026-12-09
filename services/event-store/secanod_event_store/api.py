"""FastAPI surface of the secAnoD Event Store POC."""

import asyncio
import json
import logging
import os
import time
from contextlib import asynccontextmanager, suppress
from datetime import datetime
from typing import Any, Literal

import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse

from .config import Settings
from .contracts import parse_feedback_message
from .models import BaselineWriteRequest, ContractError, TrainingExportRequest, WindowWriteRequest
from .storage import (
    RELATED_ALERTS_DEFAULT_LIMIT,
    RELATED_ALERTS_MAX_LIMIT,
    QuestDBClient,
    QuestDBError,
    QuestDBEventStore,
)
from .training_export import PARQUET_MEDIA_TYPE, build_training_samples, write_training_parquet

log = logging.getLogger(__name__)


def make_store(settings: Settings) -> QuestDBEventStore:
    return QuestDBEventStore(
        QuestDBClient(settings.questdb_url, timeout=settings.request_timeout_seconds),
        settings.schema_file,
        retention_policy=settings.retention_policy,
        baseline_visibility_timeout_seconds=settings.request_timeout_seconds,
        feedback_visibility_timeout_seconds=settings.request_timeout_seconds,
    )


def get_store(request: Request) -> QuestDBEventStore:
    return request.app.state.store


def dump_models(items: list[Any]) -> list[dict[str, Any]]:
    return [item.model_dump(by_alias=True, mode="json") for item in items]


def stream_models_response(items, extra_fields: dict[str, Any] | None = None) -> StreamingResponse:
    """Serialize a model envelope incrementally without one response-sized copy."""
    iterator = iter(items)
    try:
        first = next(iterator)
    except StopIteration:
        first = None

    def generate():
        count = 0
        yield '{"items":['
        item = first
        while item is not None:
            if count:
                yield ","
            yield json.dumps(item.model_dump(by_alias=True, mode="json"), separators=(",", ":"))
            count += 1
            try:
                item = next(iterator)
            except StopIteration:
                item = None
        yield f'],"count":{count}'
        for key, value in (extra_fields or {}).items():
            yield f",{json.dumps(key)}:{json.dumps(value)}"
        yield "}"

    return StreamingResponse(generate(), media_type="application/json")


def init_schema_with_retry(store: Any, attempts: int = 30, delay_seconds: float = 1.0) -> None:
    for attempt in range(attempts):
        try:
            store.init_schema()
            return
        except QuestDBError:
            if attempt == attempts - 1:
                raise
            time.sleep(delay_seconds)


async def retention_sweep_loop(store: Any, interval_seconds: float) -> None:
    while True:
        try:
            await asyncio.to_thread(store.sweep_retention)
        except QuestDBError as exc:
            log.warning("retention sweep failed: %s", exc)
        await asyncio.sleep(interval_seconds)


def create_app(store: Any | None = None, settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    own_store = store is None
    store = store or make_store(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        init_schema_with_retry(store)
        app.state.store = store
        sweep_task = None
        if settings.retention_policy.rules and hasattr(store, "sweep_retention"):
            sweep_task = asyncio.create_task(
                retention_sweep_loop(store, settings.retention_sweep_interval_seconds)
            )
        try:
            yield
        finally:
            if sweep_task is not None:
                sweep_task.cancel()
                with suppress(asyncio.CancelledError):
                    await sweep_task
            if own_store and hasattr(store, "close"):
                store.close()

    app = FastAPI(title="secAnoD Event Store", version="1.0.0-poc", lifespan=lifespan)
    app.state.settings = settings

    @app.get("/v1/health")
    def health(store=Depends(get_store)):
        if not store.healthy():
            raise HTTPException(status_code=503, detail="QuestDB backend unavailable")
        return {"status": "ok", "backend": "questdb"}

    @app.get("/v1/alerts")
    def list_alerts(
        entity: str | None = None,
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        rule: str | None = None,
        priority: str | None = None,
        uc: str | None = None,
        limit: int | None = Query(default=None, gt=0),
        store=Depends(get_store),
    ):
        if hasattr(store, "iter_search_alerts"):
            items = store.iter_search_alerts(entity, from_time, to_time, rule, priority, uc, limit)
        else:
            items = store.search_alerts(entity, from_time, to_time, rule, priority, uc, limit)
        return stream_models_response(items)

    @app.get("/v1/alerts/{alert_id}")
    def get_alert(alert_id: str, store=Depends(get_store)):
        alert = store.get_alert(alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail="alert not found")
        return alert.model_dump(by_alias=True, mode="json")

    @app.get("/v1/related/{alert_id}")
    def related_alerts(
        alert_id: str,
        window: int = Query(gt=0),
        limit: int = Query(default=RELATED_ALERTS_DEFAULT_LIMIT, gt=0, le=RELATED_ALERTS_MAX_LIMIT),
        store=Depends(get_store),
    ):
        try:
            items, total = store.related_alerts(alert_id, window, limit)
        except KeyError:
            raise HTTPException(status_code=404, detail="alert not found") from None
        return stream_models_response(items, {"total": total, "truncated": total > len(items)})

    @app.get("/v1/detections")
    def list_detections(
        entity: str | None = None,
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        label: str | None = None,
        uc: str | None = None,
        limit: int | None = Query(default=None, gt=0),
        store=Depends(get_store),
    ):
        if hasattr(store, "iter_search_detections"):
            items = store.iter_search_detections(entity, from_time, to_time, label, uc, limit)
        else:
            items = store.search_detections(entity, from_time, to_time, label, uc, limit)
        return stream_models_response(items)

    @app.post("/v1/feedback")
    def submit_feedback(body: dict[str, Any], request: Request, store=Depends(get_store)):
        settings = request.app.state.settings
        try:
            feedback = parse_feedback_message(body, settings.data_class)
        except ContractError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        if feedback.type == "false_positive":
            alert = store.get_alert(feedback.alert_id, include_sensitive=True)
            if alert is None:
                raise HTTPException(
                    status_code=422, detail="false-positive feedback references an unknown alert"
                )
            feedback.rule_id = alert.rule_id
            if alert.data_class == "sensitive":
                # The reference itself is sensitive: an export-visible feedback row
                # would expose the sensitive alert/rule linkage.
                feedback.data_class = "sensitive"

        written = store.insert_feedback_if_absent(feedback)
        return {"feedbackId": feedback.feedback_id, "written": 1 if written else 0, "duplicate": not written}

    @app.get("/v1/rules/{rule_id}/feedback")
    def rule_feedback(
        rule_id: str,
        uc: str | None = None,
        limit: int = Query(default=5, gt=0, le=100),
        store=Depends(get_store),
    ):
        summary = store.feedback_summary(rule_id, uc=uc, latest_limit=limit)
        items = summary.pop("items")
        return {
            "ruleId": rule_id,
            "counts": summary,
            "items": dump_models(items),
            "count": len(items),
        }

    @app.post("/v1/exports/training")
    def export_training(
        body: TrainingExportRequest | None = Body(default=None),
        store=Depends(get_store),
    ):
        body = body or TrainingExportRequest()
        feedback_items = store.search_feedback(
            uc=body.uc, from_time=body.from_time, to_time=body.to_time, limit=body.limit
        )
        rows = build_training_samples(store, feedback_items, body.dataset_version)
        payload = write_training_parquet(rows, body.dataset_version)
        return Response(
            content=payload,
            media_type=PARQUET_MEDIA_TYPE,
            headers={
                "Content-Disposition": (
                    f'attachment; filename="secanod-training-{body.dataset_version}.parquet"'
                ),
                "X-SecAnoD-Dataset-Version": body.dataset_version,
                "X-SecAnoD-Row-Count": str(len(rows)),
            },
        )

    @app.get("/v1/stats")
    def stats(
        bucket: str = "hour",
        group: str = "rule,priority",
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        uc: str | None = None,
        store=Depends(get_store),
    ):
        groups = [part.strip() for part in group.split(",") if part.strip()]
        try:
            items = store.alert_stats(bucket, groups, from_time, to_time, uc)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"bucket": bucket, "groups": groups, "items": items, "count": len(items)}

    @app.get("/v1/baselines/{entity}/{signal}")
    def get_baseline(
        entity: str,
        signal: str,
        request: Request,
        uc: str | None = None,
        version: int | None = Query(default=None, gt=0),
        status: Literal["training", "active", "retired"] | None = None,
        store=Depends(get_store),
    ):
        settings = request.app.state.settings
        baseline = store.get_baseline(entity, signal, uc=uc or settings.uc, version=version, status=status)
        if baseline is None:
            raise HTTPException(status_code=404, detail="baseline not found")
        return baseline.model_dump(by_alias=True, mode="json")

    @app.put("/v1/baselines/{entity}/{signal}")
    def put_baseline(
        entity: str,
        signal: str,
        body: BaselineWriteRequest,
        request: Request,
        store=Depends(get_store),
    ):
        settings = request.app.state.settings
        try:
            baseline = store.put_baseline(
                entity,
                signal,
                body,
                uc=body.uc or settings.uc,
                data_class=body.data_class or settings.data_class,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "entity": entity,
            "signal": signal,
            "version": baseline.version,
            "status": baseline.status,
            "written": 1,
        }

    @app.get("/v1/windows/{entity}")
    def get_windows(entity: str, uc: str | None = None, store=Depends(get_store)):
        items = store.get_windows(entity, uc)
        return {"entity": entity, "items": dump_models(items), "count": len(items)}

    @app.put("/v1/windows/{entity}")
    def put_windows(entity: str, body: WindowWriteRequest, request: Request, store=Depends(get_store)):
        settings = request.app.state.settings
        count = store.put_windows(
            entity,
            body.windows,
            uc=body.uc or settings.uc,
            data_class=body.data_class or settings.data_class,
        )
        return {"entity": entity, "written": count}

    return app


def main() -> None:
    uvicorn.run(
        create_app(),
        host=os.getenv("API_HOST", "127.0.0.1"),
        port=int(os.getenv("API_PORT", "19120")),
    )
