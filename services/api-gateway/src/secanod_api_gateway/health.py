"""Health heartbeat messages."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from secanod_api_gateway import __version__
from secanod_api_gateway.config import GatewayConfig
from secanod_api_gateway.kafka import create_producer

logger = logging.getLogger(__name__)


def heartbeat_message(config: GatewayConfig) -> dict[str, Any]:
    return {
        "eventId": str(uuid.uuid4()),
        "eventType": "ApiGatewayHealth",
        "eventSource": "secanod.api-gateway",
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "specVersion": "1.0",
        "payload": {
            "uc": config.uc,
            "status": "up",
            "version": __version__,
            "enabledSources": config.sources.enabled_names(),
            "ruleSetId": config.rule_set_id,
        },
    }


class HealthPublisher:
    def __init__(self, config: GatewayConfig):
        self.config = config
        self.stopped = asyncio.Event()

    async def stop(self) -> None:
        self.stopped.set()

    async def run(self) -> None:
        while not self.stopped.is_set():
            producer = None
            try:
                producer = create_producer(self.config)
                await producer.start()
                while not self.stopped.is_set():
                    message = heartbeat_message(self.config)
                    await producer.send_and_wait(
                        self.config.health_topic,
                        json.dumps(message, separators=(",", ":")).encode("utf-8"),
                    )
                    try:
                        await asyncio.wait_for(
                            self.stopped.wait(), timeout=self.config.health.interval_seconds
                        )
                    except TimeoutError:
                        pass
            except asyncio.CancelledError:
                raise
            except Exception:
                if not self.stopped.is_set():
                    logger.exception("health publisher error; retrying")
                    try:
                        await asyncio.wait_for(self.stopped.wait(), timeout=1.0)
                    except TimeoutError:
                        pass
            finally:
                if producer is not None:
                    try:
                        await producer.stop()
                    except Exception:
                        logger.debug("health producer close failed", exc_info=True)
