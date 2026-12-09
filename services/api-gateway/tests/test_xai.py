from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace

import pytest

from secanod_api_gateway import xai as xai_module
from secanod_api_gateway.xai import XaiContractError, XaiReportIndex, parse_xai_report
from secanod_api_gateway.xai_report_producer import synthetic_report
from tests.conftest import load_fixture, make_config


def fixture_report_bytes(uc: str = "UC5") -> bytes:
    return json.dumps(synthetic_report(load_fixture(), uc), separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def test_parse_valid_xai_report_envelope():
    report = parse_xai_report(fixture_report_bytes(), "UC5")

    assert report is not None
    assert report["eventType"] == "XaiReportGenerated"
    assert report["payload"]["alertRef"] == load_fixture()["id"]


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda r: r.update(eventType="OtherEvent"), "eventType"),
        (lambda r: r.update(specVersion="2.0"), "specVersion"),
        (lambda r: r["payload"].update(reportId="report--XYZ"), "reportId"),
        (lambda r: r["payload"].update(alertRef=""), "alertRef"),
    ],
)
def test_parse_rejects_malformed_xai_reports(mutate, message):
    report = synthetic_report(load_fixture(), "UC5")
    mutate(report)

    with pytest.raises(XaiContractError, match=message):
        parse_xai_report(json.dumps(report).encode(), "UC5")


@pytest.mark.parametrize(
    "raw",
    [
        b"1" * 5000,
        (b"[" * 20000) + (b"]" * 20000),
    ],
)
def test_parse_wraps_pathological_json_failures(raw):
    with pytest.raises(XaiContractError, match="message is not JSON"):
        parse_xai_report(raw, "UC5")


def test_parse_ignores_reports_for_another_uc():
    assert parse_xai_report(fixture_report_bytes("UC9"), "UC5") is None


def test_index_is_idempotent_and_looks_up_by_report_or_alert():
    raw = fixture_report_bytes()
    index = XaiReportIndex(make_config())

    assert index.add(raw) is True
    assert index.add(raw) is True
    report = parse_xai_report(raw, "UC5")
    assert report is not None
    report_id = report["payload"]["reportId"]
    alert_id = report["payload"]["alertRef"]
    assert index.get(report_id) == report
    assert index.for_alert(alert_id) == report


def test_index_eviction_removes_the_alert_lookup():
    config = make_config(xai={"enabled": True, "topic": "secanod.int.xai", "max_entries": 1})
    index = XaiReportIndex(config)
    first = parse_xai_report(fixture_report_bytes(), "UC5")
    assert first is not None
    second = json.loads(json.dumps(first))
    second["payload"]["reportId"] = "report--" + "0" * 40
    second["payload"]["alertRef"] = "bundle--second"

    index.add(json.dumps(first).encode())
    index.add(json.dumps(second).encode())

    assert index.get(first["payload"]["reportId"]) is None
    assert index.for_alert(first["payload"]["alertRef"]) is None
    assert index.get(second["payload"]["reportId"]) is not None


class FakeConsumer:
    def __init__(self, values, on_drained):
        self.values = values
        self.on_drained = on_drained
        self.stopped = False

    async def start(self):
        return None

    async def stop(self):
        self.stopped = True

    def __aiter__(self):
        return self._messages()

    async def _messages(self):
        for value in self.values:
            yield SimpleNamespace(value=value)
        await self.on_drained()


async def test_xai_runner_consumes_reports_without_committing_offsets(monkeypatch):
    index = XaiReportIndex(make_config())
    raw = fixture_report_bytes()
    calls = []

    def create_consumer(config, topic, group_id, **kwargs):
        calls.append((topic, group_id, kwargs))

        async def drained():
            await index.stop()

        return FakeConsumer([b"not-json", raw], drained)

    monkeypatch.setattr(xai_module, "create_consumer", create_consumer)

    await asyncio.wait_for(index.run(), 2.0)

    report = parse_xai_report(raw, "UC5")
    assert report is not None
    assert index.get(report["payload"]["reportId"]) == report
    topic, group_id, kwargs = calls[0]
    assert topic == "secanod.int.xai"
    assert group_id is None
    assert kwargs == {"enable_auto_commit": False}


async def test_xai_runner_drops_malformed_messages_and_keeps_consuming(monkeypatch, caplog):
    index = XaiReportIndex(make_config())
    raw = fixture_report_bytes()

    def create_consumer(config, topic, group_id, **kwargs):
        async def drained():
            await index.stop()

        return FakeConsumer([b"1" * 5000, raw], drained)

    monkeypatch.setattr(xai_module, "create_consumer", create_consumer)

    with caplog.at_level(logging.WARNING, logger="secanod_api_gateway.xai"):
        await asyncio.wait_for(index.run(), 2.0)

    assert any("dropping malformed XAI report" in r.getMessage() for r in caplog.records)
    report = parse_xai_report(raw, "UC5")
    assert report is not None
    assert index.for_alert(report["payload"]["alertRef"]) == report
