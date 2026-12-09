from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from secanod_api_gateway import event_store as event_store_module
from secanod_api_gateway.config import GatewayConfig

FIXTURES = Path("fixtures/stix/d1")


def load_fixture(name: str = "d1-a2-rule20-icmp-redirect.json") -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def compact_fixture(name: str = "d1-a2-rule20-icmp-redirect.json") -> bytes:
    return json.dumps(load_fixture(name), separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def base_config_dict() -> dict[str, Any]:
    return {
        "uc": "UC5",
        "kafka": {"bootstrap": "broker:9092", "security": "plaintext"},
        "sources": {
            "rule-alerts": {"enabled": True, "topic": "secanod.int.rule-alerts"},
            "detections": {"enabled": False, "topic": "secanod.int.detections"},
        },
        "xai": {"enabled": True, "topic": "secanod.int.xai", "max_entries": 10000},
        "output": {"alerts_topic": "{uc}.SECANOD.alerts", "health_topic": "{uc}.SECANOD.health"},
        "filters": {"include_rules": [], "exclude_rules": [], "min_priority": "low"},
        "priority_overrides": {},
        "event_store": {"url": "http://event-store:8000", "timeout_seconds": 1.0},
        "api": {"read_only": True, "feedback": False},
        "health": {"interval_seconds": 1.0},
        "rule_set_id": "test-rules",
    }


def make_config(**changes: Any) -> GatewayConfig:
    data = base_config_dict()
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(data.get(key), dict):
            merged = copy.deepcopy(data[key])
            merged.update(value)
            data[key] = merged
        else:
            data[key] = value
    return GatewayConfig.model_validate(data)


@pytest.fixture
def fixture_bundle() -> dict[str, Any]:
    return load_fixture()


def bundle_bytes(
    name: str = "d1-a2-rule20-icmp-redirect.json",
    *,
    rule_id: str | None = None,
    priority: str | None = None,
) -> bytes:
    """Compact fixture bytes, optionally with a different rule id or priority."""

    bundle = load_fixture(name)
    attack = next(obj for obj in bundle["objects"] if obj["type"] == "x-attack-type")
    if rule_id is not None:
        attack["external_references"][0]["external_id"] = rule_id
    if priority is not None:
        attack["extensions"]["x-attack-type-ext"]["priority"] = priority
    return json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class FakeProducer:
    """Stand-in for AIOKafkaProducer: records sends, can fail on start/stop."""

    def __init__(self, *, start_error: Exception | None = None, stop_error: Exception | None = None):
        self.start_error = start_error
        self.stop_error = stop_error
        self.started = False
        self.stopped = False
        self.sent: list[tuple[str, bytes]] = []
        self.on_send: Callable[[FakeProducer], Awaitable[None]] | None = None

    async def start(self) -> None:
        if self.start_error is not None:
            raise self.start_error
        self.started = True

    async def stop(self) -> None:
        self.stopped = True
        if self.stop_error is not None:
            raise self.stop_error

    async def send_and_wait(self, topic: str, value: bytes) -> None:
        self.sent.append((topic, value))
        if self.on_send is not None:
            await self.on_send(self)


def shrink_retry_backoff(monkeypatch: pytest.MonkeyPatch, module: Any, max_seconds: float = 0.01) -> None:
    """Cap the ``asyncio.wait_for`` timeouts used by a background runner module.

    The relay and health publisher back off 1 s after an error; tests keep the same code
    path (including the TimeoutError branch) but wait at most ``max_seconds``.
    """

    real_wait_for = asyncio.wait_for

    def fast_wait_for(aw: Any, timeout: float) -> Any:
        return real_wait_for(aw, min(timeout, max_seconds))

    monkeypatch.setattr(
        module,
        "asyncio",
        SimpleNamespace(Event=asyncio.Event, CancelledError=asyncio.CancelledError, wait_for=fast_wait_for),
    )


class UpstreamEventStore:
    """httpx.MockTransport handler that records requests and serves canned responses."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.response: httpx.Response | Exception = httpx.Response(200, json={"items": []})

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if isinstance(self.response, Exception):
            raise self.response
        return self.response

    @property
    def last(self) -> httpx.Request:
        return self.requests[-1]


def route_event_store_to(monkeypatch, upstream: UpstreamEventStore) -> None:
    """Make EventStoreClient talk to ``upstream`` through httpx.MockTransport (no sockets)."""

    real_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(upstream)

    def async_client(**kwargs):
        return real_async_client(transport=transport, **kwargs)

    monkeypatch.setattr(
        event_store_module, "httpx", SimpleNamespace(AsyncClient=async_client, HTTPError=httpx.HTTPError)
    )
