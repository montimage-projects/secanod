"""Small secAISOAR consumer contract stub for POC tests.

It implements the documented MMTProbeAdapter normalization for STIX alerts and
keeps normalized alerts in memory. It is not secAISOAR itself.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import datetime
from typing import Any

import uvicorn
from aiokafka import AIOKafkaConsumer
from fastapi import FastAPI

from secanod_api_gateway.stix import (
    address_values,
    alert_timestamp,
    attack_extension,
    attack_object,
    load_bundle,
    probe_id,
    rule_id_of,
)

logger = logging.getLogger(__name__)
PRIORITY_LEVEL = {"critical": 15, "high": 12, "medium": 7, "low": 3}
TYPE_LEVEL = {"attack": 12, "evasion": 10, "anomaly": 7, "security": 5, "warning": 5, "info": 3}


def _unix_seconds(iso_time: str) -> float:
    try:
        return datetime.fromisoformat(iso_time.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def normalize_stix_alert(bundle: dict[str, Any], raw: str) -> dict[str, Any]:
    attack = attack_object(bundle) or {}
    ext = attack_extension(bundle)
    rule_id = rule_id_of(attack)
    priority = str(ext.get("priority", "")).lower()
    if priority not in PRIORITY_LEVEL:
        priority = ""
    rule_type = str(ext.get("rule_type") or "attack")
    verdict = str(ext.get("verdict") or "detected")
    level = PRIORITY_LEVEL.get(priority) or TYPE_LEVEL.get(rule_type, 5)
    timestamp = _unix_seconds(alert_timestamp(bundle))
    addresses = address_values(bundle)
    bundle_uuid = bundle.get("id", "").split("--", 1)[-1]
    ts_text = f"{timestamp:.6f}".rstrip("0").rstrip(".")
    doc_id = f"mmt-{probe_id(bundle)}-{ts_text}-{rule_id}-{bundle_uuid}"
    return {
        "_id": doc_id,
        "_index": "mmt-alerts",
        "_source": {
            "timestamp": alert_timestamp(bundle),
            "observer": {"id": str(probe_id(bundle)), "name": f"mmt-probe-{probe_id(bundle)}", "type": "ids"},
            "rule": {
                "id": rule_id,
                "level": level,
                "description": attack.get("name", ""),
                "groups": [rule_type, verdict, "security"],
            },
            "data": {
                "probe_id": probe_id(bundle),
                "code": rule_id,
                "status": verdict,
                "category": rule_type,
                "srcip": addresses[0] if addresses else "",
                "dstip": addresses[1] if len(addresses) > 1 else "",
                "priority": priority,
                "mmt_format": "stix",
                "stix_bundle_id": bundle.get("id", ""),
            },
        },
        "_raw": raw,
    }


async def consume_alerts(
    store: dict[str, dict[str, Any]], bootstrap: str, topic: str, stopped: asyncio.Event
) -> None:
    while not stopped.is_set():
        consumer = AIOKafkaConsumer(
            topic,
            bootstrap_servers=bootstrap,
            group_id="secanod-api-gateway-secaisoar-stub",
            auto_offset_reset="earliest",
            enable_auto_commit=True,
        )
        try:
            await consumer.start()
            async for message in consumer:
                if stopped.is_set():
                    break
                try:
                    raw = message.value.decode("utf-8")
                    record = normalize_stix_alert(load_bundle(raw), raw)
                    store[record["_id"]] = record
                except Exception as exc:
                    logger.warning("secAISOAR stub dropped malformed output alert: %s", exc)
        except asyncio.CancelledError:
            raise
        except Exception:
            if not stopped.is_set():
                logger.exception("secAISOAR stub consumer error; retrying")
                try:
                    await asyncio.wait_for(stopped.wait(), timeout=1.0)
                except TimeoutError:
                    pass
        finally:
            with suppress(Exception):
                await consumer.stop()


def create_app() -> FastAPI:
    bootstrap = os.environ.get("SECANOD_SECAISOAR_STUB_BOOTSTRAP", "127.0.0.1:9092")
    topic = os.environ.get("SECANOD_SECAISOAR_STUB_TOPIC", "UC5.SECANOD.alerts")
    store: dict[str, dict[str, Any]] = {}

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        stopped = asyncio.Event()
        task = asyncio.create_task(consume_alerts(store, bootstrap, topic, stopped))
        try:
            yield
        finally:
            stopped.set()
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="secAISOAR MMTProbeAdapter contract stub", lifespan=lifespan)

    @app.get("/alerts")
    async def alerts() -> dict[str, Any]:
        return {"items": list(store.values())}

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "up", "component": "secaisoar-contract-stub"}

    return app


def main() -> None:
    uvicorn.run(create_app(), host=os.environ.get("HOST", "127.0.0.1"), port=8000, log_level="info")


if __name__ == "__main__":
    main()
