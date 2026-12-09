from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from secanod_xai.evidence import RuleCatalogue
from secanod_xai.intake import load_inputs
from secanod_xai.playbooks import PlaybookCatalogue, PlaybookMapper

FIXTURES = Path("tests/fixtures")


@pytest.fixture
def mapper(config):
    return PlaybookMapper(
        PlaybookCatalogue(config.playbook_catalogue_path), RuleCatalogue(config.rule_catalogue_path)
    )


def test_public_catalogue_is_loaded_with_stable_ai4soar_ids(config):
    catalogue = PlaybookCatalogue(config.playbook_catalogue_path)
    assert len(catalogue.entries) == 18
    assert catalogue.source["repository"] == "https://github.com/Montimage/ai4soar"
    expected_commit = "2bfc17f1e93c1a9c7d38fe65f1c9bbfa8bff9685"  # pragma: allowlist secret
    assert catalogue.source["commit"] == expected_commit
    assert "pb-t1499-block-dos-source" in {entry.playbook_id for entry in catalogue.entries}


def test_detection_mitre_technique_maps_to_public_playbook(config, mapper):
    detection = load_inputs([FIXTURES / "o5-detection.json"])[0]
    match = mapper.map(detection)
    assert match.playbook_ref == "pb-t1499-block-dos-source"
    assert match.reason_if_none is None
    assert match.technique == "T1499"


def test_rule_alert_type_maps_through_catalogue_metadata(mapper):
    alert = load_inputs([FIXTURES / "d1" / "a3"])[0]
    match = mapper.map(alert)
    assert alert.rule_id == "230"
    assert match.playbook_ref == "pb-t1499-block-dos-source"
    assert match.reason_if_none is None


def test_parent_technique_fallback_matches_ai4soar_loader_behavior(config, mapper):
    detection = load_inputs([FIXTURES / "o5-detection.json"])[0]
    detection = replace(detection, mitre=("T1557.001",))
    match = mapper.map(detection)
    assert match.playbook_ref == "pb-t1557-arp-poisoning"
    assert match.technique == "T1557.001"


def test_unmapped_rule_has_a_deterministic_absence_reason(mapper):
    alert = load_inputs([FIXTURES / "d1" / "a2" / "icmp-redirect-rule20.stix.json"])[0]
    match = mapper.map(alert)
    assert match.playbook_ref is None
    assert match.reason_if_none == (
        "no MITRE technique is available for rule 20; secAISOAR playbook mapping is not possible"
    )


def test_uncovered_technique_has_a_deterministic_absence_reason(config, mapper):
    detection = load_inputs([FIXTURES / "o5-detection.json"])[0]
    detection = replace(detection, mitre=("T9999",))
    match = mapper.map(detection)
    assert match.playbook_ref is None
    assert match.reason_if_none == (
        "no secAISOAR playbook covers MITRE technique(s) T9999 for detection heartbeat-flood"
    )


def test_invalid_catalogue_is_rejected(tmp_path, config):
    path = tmp_path / "bad.yaml"
    path.write_text("playbooks: []\n")
    with pytest.raises(ValueError, match="non-empty playbooks"):
        PlaybookCatalogue(path)
