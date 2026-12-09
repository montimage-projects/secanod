from __future__ import annotations

from dataclasses import replace

import pytest

from secanod_xai.evidence import InMemoryAlertIndex
from secanod_xai.intake import load_inputs
from secanod_xai.models import Alert, AlertKind
from secanod_xai.report import ReportSizeError, report_size_bytes
from secanod_xai.service import ReportPublishError, XaiService
from secanod_xai.validation import validate_contract

FIXTURE = "tests/fixtures/d1/a1"


class CapturingPublisher:
    def __init__(self):
        self.published = []

    def publish(self, topic, message, key=None):
        self.published.append((topic, message, key))


def test_oversized_report_is_degraded_before_it_is_produced(config):
    cfg = replace(config, report_max_bytes=2500)
    publisher = CapturingPublisher()
    service = XaiService(cfg, publisher=publisher)
    alert = load_inputs([FIXTURE])[0]

    returned = service.process_alert(alert)

    assert returned["payload"]["degraded"] is True
    assert len(publisher.published) == 1
    _, report, key = publisher.published[0]
    assert key == report["payload"]["reportId"]
    assert report["payload"]["degraded"] is True
    assert report["payload"]["degradationReason"]
    assert report_size_bytes(report) <= 2500
    validate_contract(report, "xai-report-o3.schema.json")
    assert service.degraded_report_count == 1


def _synthetic_rule_alert(alert_id: str, timestamp: float) -> Alert:
    return Alert(
        alert_id=alert_id,
        kind=AlertKind.RULE_ALERT,
        timestamp=timestamp,
        uc="UC5",
        priority="high",
        source_ip="192.0.2.1",
        rule_id="56",
    )


@pytest.mark.parametrize("budget", [1800, 1200])
def test_degraded_report_preserves_bounded_correlation_context_and_references(config, budget):
    target = _synthetic_rule_alert("target", 106.0)
    related = [_synthetic_rule_alert(f"related-{index}", 100.0 + index) for index in range(6)]
    cfg = replace(config, related_alert_limit=2, report_max_bytes=budget)
    publisher = CapturingPublisher()
    service = XaiService(cfg, publisher=publisher)

    report = service.process_alert(target, InMemoryAlertIndex([target, *related]))

    payload = report["payload"]
    assert payload["degraded"] is True
    assert report_size_bytes(report) <= budget
    validate_contract(report, "xai-report-o3.schema.json")
    assert payload["elements"]["relatedAlerts"] == ["related-4", "related-5"]

    summary = next(item for item in payload["evidence"] if item.get("type") == "related-alerts-summary")
    assert summary["attributes"] == {"total": 6, "embedded": 2, "omitted": 4, "limit": 2}

    evidence_ids = {item["id"] for item in payload["evidence"]}
    for signal in payload["elements"].get("signals", []):
        assert signal["evidenceId"] in evidence_ids
    root_event = payload["rootCause"]["event"]
    if root_event is not None:
        assert root_event in evidence_ids


def test_degraded_report_that_cannot_carry_required_context_fails_loudly_and_is_counted(config):
    target = _synthetic_rule_alert("target", 106.0)
    related = [_synthetic_rule_alert(f"related-{index}", 100.0 + index) for index in range(6)]
    cfg = replace(config, related_alert_limit=2, report_max_bytes=100)
    publisher = CapturingPublisher()
    service = XaiService(cfg, publisher=publisher)

    with pytest.raises(ReportSizeError, match="still larger than 100 bytes"):
        service.process_alert(target, InMemoryAlertIndex([target, *related]))

    assert publisher.published == []
    assert service.failure_count == 1
    assert service.failures[0]["alert_id"] == "target"
    assert "still larger than 100 bytes" in service.failures[0]["error"]


class SizeOncePublisher:
    def __init__(self):
        self.published = []
        self.calls = 0

    def publish(self, topic, message, key=None):
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("MSG_SIZE_TOO_LARGE")
        self.published.append((topic, message, key))


def test_msg_size_too_large_retries_once_with_a_degraded_report(config):
    publisher = SizeOncePublisher()
    service = XaiService(config, publisher=publisher)
    alert = load_inputs([FIXTURE])[0]

    service.process_alert(alert)

    assert publisher.calls == 2
    assert len(publisher.published) == 1
    report = publisher.published[0][1]
    assert report["payload"]["degraded"] is True
    validate_contract(report, "xai-report-o3.schema.json")
    assert service.degraded_report_count == 1


class FailingPublisher:
    def publish(self, topic, message, key=None):
        raise RuntimeError("broker unavailable")


def test_per_alert_publish_failure_is_raised_counted_and_visible(config, capsys):
    service = XaiService(config, publisher=FailingPublisher())
    alert = load_inputs([FIXTURE])[0]

    with pytest.raises(ReportPublishError, match="unable to publish XAI report"):
        service.process_alert(alert)

    assert service.failure_count == 1
    assert service.failures == [
        {"alert_id": alert.alert_id, "error": "unable to publish XAI report: broker unavailable"}
    ]
    err = capsys.readouterr().err
    assert f"secanod-xai: alert failure {alert.alert_id}" in err
    assert "failures: 1" in err
