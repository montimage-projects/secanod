from __future__ import annotations

import pytest

from secanod_xai.evidence import EvidenceBuilder, InMemoryAlertIndex, RuleCatalogue
from secanod_xai.models import Alert, AlertKind


def _alert(alert_id: str, timestamp: float) -> Alert:
    return Alert(
        alert_id=alert_id,
        kind=AlertKind.RULE_ALERT,
        timestamp=timestamp,
        uc="UC5",
        priority="high",
        source_ip="192.0.2.1",
        rule_id="56",
    )


def test_related_alert_cap_keeps_newest_embedded_alerts_and_reports_the_total():
    target = _alert("target", 106.0)
    related = [_alert(f"related-{index}", 100.0 + index) for index in range(6)]
    builder = EvidenceBuilder(
        RuleCatalogue("config/rule-catalogue.yaml"),
        300,
        related_alert_limit=2,
    )

    evidence = builder.build(target, InMemoryAlertIndex([target, *related]))

    assert evidence.related_alert_ids == ("related-4", "related-5")
    summary = next(item for item in evidence.items if item.evidence_type == "related-alerts-summary")
    assert summary.attributes == {"total": 6, "embedded": 2, "omitted": 4, "limit": 2}
    assert "6 related alerts" in summary.summary
    embedded = {item.ref for item in evidence.items if item.evidence_type == "related-alert"}
    assert embedded == {"related-4", "related-5"}


@pytest.mark.parametrize("limit", [0, -1])
def test_related_alert_limit_must_be_positive(limit):
    with pytest.raises(ValueError, match="positive integer"):
        EvidenceBuilder(RuleCatalogue("config/rule-catalogue.yaml"), 300, related_alert_limit=limit)
