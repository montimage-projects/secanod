from __future__ import annotations

import json
from pathlib import Path

import pytest

from secanod_xai.intake import load_inputs, parse_message
from secanod_xai.models import AlertKind
from secanod_xai.validation import validate_contract

FIXTURES = Path("tests/fixtures")


def test_d1_stix_fixtures_validate_against_input_contract():
    files = sorted((FIXTURES / "d1").rglob("*.stix.json"))
    assert files
    for path in files:
        validate_contract(json.loads(path.read_text()), "stix-rule-alert.schema.json")


def test_o5_fixture_validates_against_detection_contract():
    validate_contract(json.loads((FIXTURES / "o5-detection.json").read_text()), "detection-o5-o7.schema.json")


def test_stix_intake_normalises_rule_alert():
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    assert alert.kind == AlertKind.RULE_ALERT
    assert alert.rule_id == "230"
    assert alert.priority == "high"
    assert alert.uc == "UC5"
    assert alert.trace
    assert alert.trace[0].attributes["OCPP_EXAMPLE.action"] == "Heartbeat"


def test_o5_intake_normalises_detection():
    message = json.loads((FIXTURES / "o5-detection.json").read_text())
    alert = parse_message(message)
    assert alert.kind == AlertKind.DETECTION
    assert alert.label == "heartbeat-flood"
    assert len(alert.indicators) == 2
    assert alert.related_alert_ids


def test_intake_rejects_unknown_document():
    with pytest.raises(ValueError, match="unsupported input"):
        parse_message({"type": "not-an-alert"})
