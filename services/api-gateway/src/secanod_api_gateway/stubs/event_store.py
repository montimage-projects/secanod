"""Small in-memory Event Store contract stub for POC tests.

This is not the secAnoD Event Store. It implements only the contract surface the
Gateway and end-to-end checks use while the real sibling component is unavailable.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any

import uvicorn
from aiokafka import AIOKafkaConsumer
from fastapi import FastAPI, HTTPException, Query

from secanod_api_gateway.feedback import validate_feedback_envelope
from secanod_api_gateway.stix import (
    address_values,
    alert_timestamp,
    attack_object,
    load_bundle,
    priority_of,
    rule_id_of,
)

logger = logging.getLogger(__name__)


def record_from_bundle(bundle: dict[str, Any], uc: str) -> dict[str, Any]:
    attack = attack_object(bundle) or {}
    addresses = address_values(bundle)
    return {
        "timestamp": alert_timestamp(bundle),
        "stixId": bundle["id"],
        "ruleId": rule_id_of(attack),
        "priority": priority_of(bundle),
        "src": addresses[0] if addresses else None,
        "dst": addresses[1] if len(addresses) > 1 else None,
        "uc": uc,
        "dataClass": "internal",
        "bundle": bundle,
    }


class UnknownFeedbackAlertError(ValueError):
    pass


class InMemoryEventStoreStub:
    def __init__(self, uc: str):
        self.uc = uc
        self.alerts: dict[str, dict[str, Any]] = {}
        self.feedback: dict[str, dict[str, Any]] = {}

    def add(self, bundle: dict[str, Any]) -> None:
        record = record_from_bundle(bundle, self.uc)
        self.alerts[record["stixId"]] = record

    def search(
        self,
        entity: str | None = None,
        from_time: str | None = None,
        to: str | None = None,
        rule: str | None = None,
        priority: str | None = None,
        uc: str | None = None,
    ) -> list[dict[str, Any]]:
        items = sorted(self.alerts.values(), key=lambda item: item["timestamp"])
        result = []
        for item in items:
            if entity and entity not in (item.get("src"), item.get("dst")):
                continue
            if from_time and item["timestamp"] < from_time:
                continue
            if to and item["timestamp"] > to:
                continue
            if rule and item["ruleId"] != rule:
                continue
            if priority and item["priority"] != priority.lower():
                continue
            if uc and item["uc"] != uc:
                continue
            result.append(item)
        return result

    def add_feedback(self, envelope: dict[str, Any]) -> bool:
        error = validate_feedback_envelope(envelope)
        if error is not None:
            raise ValueError(error)
        payload = envelope["payload"]
        feedback_id = payload["feedbackId"]
        if feedback_id in self.feedback:
            return False

        rule_id = None
        alert_id = None
        if payload["type"] == "false_positive":
            alert_id = payload["alertId"]
            alert = self.alerts.get(alert_id)
            if alert is None:
                raise UnknownFeedbackAlertError("false-positive feedback references an unknown alert")
            rule_id = alert["ruleId"]
        else:
            rule_id = payload.get("expected", {}).get("ruleId")

        self.feedback[feedback_id] = {
            "feedbackId": feedback_id,
            "timestamp": envelope["timestamp"],
            "type": payload["type"],
            "alertId": alert_id,
            "ruleId": rule_id,
            "uc": payload["uc"],
            "dataClass": payload.get("dataClass") or "internal",
            "reason": payload.get("reason"),
            "evidenceRef": payload.get("evidenceRef"),
            "payload": dict(payload),
        }
        return True

    def feedback_summary(self, rule_id: str, uc: str | None = None, limit: int = 5) -> dict[str, Any]:
        matching = [
            item
            for item in self.feedback.values()
            if item["ruleId"] == rule_id and (uc is None or item["uc"] == uc)
        ]
        items = sorted(matching, key=lambda item: item["timestamp"], reverse=True)[:limit]
        false_positive = sum(1 for item in matching if item["type"] == "false_positive")
        false_negative = sum(1 for item in matching if item["type"] == "false_negative")
        return {
            "ruleId": rule_id,
            "counts": {
                "falsePositive": false_positive,
                "falseNegative": false_negative,
                "total": false_positive + false_negative,
            },
            "items": items,
            "count": len(items),
        }

    def stats(self) -> dict[str, Any]:
        by_rule: dict[str, int] = {}
        by_priority: dict[str, int] = {}
        for item in self.alerts.values():
            by_rule[item["ruleId"]] = by_rule.get(item["ruleId"], 0) + 1
            by_priority[item["priority"]] = by_priority.get(item["priority"], 0) + 1
        return {"total": len(self.alerts), "by_rule": by_rule, "by_priority": by_priority}


async def consume_rule_alerts(
    store: InMemoryEventStoreStub, bootstrap: str, topic: str, stopped: asyncio.Event
) -> None:
    while not stopped.is_set():
        consumer = AIOKafkaConsumer(
            topic,
            bootstrap_servers=bootstrap,
            group_id="secanod-api-gateway-event-store-stub",
            auto_offset_reset="earliest",
            enable_auto_commit=True,
        )
        try:
            await consumer.start()
            async for message in consumer:
                if stopped.is_set():
                    break
                try:
                    store.add(load_bundle(message.value))
                except Exception as exc:
                    logger.warning("event store stub dropped malformed input: %s", exc)
        except asyncio.CancelledError:
            raise
        except Exception:
            if not stopped.is_set():
                logger.exception("event store stub consumer error; retrying")
                try:
                    await asyncio.wait_for(stopped.wait(), timeout=1.0)
                except TimeoutError:
                    pass
        finally:
            with suppress(Exception):
                await consumer.stop()


def create_app() -> FastAPI:
    uc = os.environ.get("SECANOD_EVENT_STORE_STUB_UC", "UC5")
    bootstrap = os.environ.get("SECANOD_EVENT_STORE_STUB_BOOTSTRAP", "127.0.0.1:9092")
    topic = os.environ.get("SECANOD_EVENT_STORE_STUB_TOPIC", "secanod.int.rule-alerts")
    store = InMemoryEventStoreStub(uc)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        stopped = asyncio.Event()
        task = asyncio.create_task(consume_rule_alerts(store, bootstrap, topic, stopped))
        try:
            yield
        finally:
            stopped.set()
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="secAnoD Event Store contract stub", lifespan=lifespan)
    app.state.store = store

    @app.get("/v1/alerts")
    async def list_alerts(
        entity: str | None = None,
        from_time: str | None = Query(default=None, alias="from"),
        to: str | None = None,
        rule: str | None = None,
        priority: str | None = None,
        uc_filter: str | None = Query(default=None, alias="uc"),
    ) -> dict[str, Any]:
        items = store.search(entity, from_time, to, rule, priority, uc_filter)
        return {"items": items, "count": len(items)}

    @app.get("/v1/alerts/{stix_id}")
    async def get_alert(stix_id: str) -> dict[str, Any]:
        try:
            return store.alerts[stix_id]
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="alert not found") from exc

    @app.post("/v1/feedback")
    async def submit_feedback(body: dict[str, Any]) -> dict[str, Any]:
        try:
            written = store.add_feedback(body)
        except UnknownFeedbackAlertError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "feedbackId": body["payload"]["feedbackId"],
            "written": 1 if written else 0,
            "duplicate": not written,
        }

    @app.get("/v1/rules/{rule_id}/feedback")
    async def rule_feedback(
        rule_id: str,
        uc: str | None = None,
        limit: int = Query(default=5, gt=0, le=100),
    ) -> dict[str, Any]:
        return store.feedback_summary(rule_id, uc=uc, limit=limit)

    @app.get("/v1/stats")
    async def stats() -> dict[str, Any]:
        return store.stats()

    @app.get("/v1/health")
    async def health() -> dict[str, str]:
        return {"status": "up", "component": "event-store-contract-stub"}

    return app


def main() -> None:
    uvicorn.run(create_app(), host=os.environ.get("HOST", "127.0.0.1"), port=8000, log_level="info")


if __name__ == "__main__":
    main()
