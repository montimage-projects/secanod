from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import yaml

from secanod_xai.evidence import EvidenceBuilder, InMemoryAlertIndex, RuleCatalogue
from secanod_xai.intake import load_inputs
from secanod_xai.policy import ElementPolicy
from secanod_xai.report import render_html, report_id_for_alert

FIXTURES = Path("tests/fixtures")


def test_evidence_builder_collects_rule_trace_and_related_alerts(config):
    alerts = load_inputs([FIXTURES / "d1" / "a1"], default_uc="UC5")
    index = InMemoryAlertIndex(alerts)
    builder = EvidenceBuilder(RuleCatalogue(config.rule_catalogue_path), config.related_window_seconds)
    evidence = builder.build(alerts[1], index)
    types = {item.evidence_type for item in evidence.items}
    assert "rule-trace" in types
    assert "related-rule-trace" in types
    assert evidence.related_alert_ids == (alerts[0].alert_id,)


def test_evidence_builder_collects_detection_indicators(config):
    detection = load_inputs([FIXTURES / "o5-detection.json"])[0]
    index = InMemoryAlertIndex([detection])
    builder = EvidenceBuilder(RuleCatalogue(config.rule_catalogue_path), config.related_window_seconds)
    evidence = builder.build(detection, index)
    indicators = [item for item in evidence.items if item.evidence_type == "indicator"]
    assert len(indicators) == len(detection.indicators)
    assert {item.attributes["signal"] for item in indicators} == {"ocpp heartbeat rate", "tcp session rate"}


def test_element_policy_never_drops_below_three(tmp_path):
    policy_file = tmp_path / "bad-policy.yaml"
    policy_file.write_text(
        yaml.safe_dump(
            {
                "default": {
                    "what": True,
                    "whyItMatters": True,
                    "signals": False,
                    "relatedAlerts": False,
                    "nextStep": False,
                }
            }
        )
    )
    try:
        ElementPolicy(policy_file)
    except ValueError as exc:
        assert "fewer than three" in str(exc)
    else:
        raise AssertionError("invalid policy was accepted")


def test_report_id_is_deterministic():
    first = report_id_for_alert("bundle--example")
    second = report_id_for_alert("bundle--example")
    assert first == second
    assert first.startswith("report--")


def test_html_report_escapes_content(service):
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    alert = replace(alert, rule_description="<script>alert(1)</script>")
    report = service.process_alert(alert)
    html = render_html(report)
    assert "<script>alert(1)</script>" not in html
    assert "secAnoD XAI report" in html
