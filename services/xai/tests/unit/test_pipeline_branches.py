from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from secanod_xai.evidence import EvidenceBuilder, InMemoryAlertIndex, RuleCatalogue
from secanod_xai.intake import (
    load_inputs,
    load_message_file,
    parse_message,
    parse_stix_rule_alert,
    parse_timestamp,
)
from secanod_xai.models import Alert, AlertKind, EvidenceBundle, EvidenceItem, TraceEvent
from secanod_xai.playbooks import PlaybookCatalogue, PlaybookMapper
from secanod_xai.policy import ElementPolicy
from secanod_xai.report import write_report_files
from secanod_xai.rootcause import TemporalRootCauseAnalyser
from secanod_xai.template_generator import TemplateGenerator
from secanod_xai.validation import ContractValidationError, validate_contract

FIXTURES = Path("tests/fixtures")


def _policy(tmp_path, data) -> Path:
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def _rule_alert(alert_id="a", **changes) -> Alert:
    base = Alert(alert_id=alert_id, kind=AlertKind.RULE_ALERT, timestamp=100.0, uc="UC5", priority="high")
    return replace(base, **changes)


# --- element policy ---------------------------------------------------------------------------


def test_policy_section_must_be_a_mapping(tmp_path):
    with pytest.raises(ValueError, match="must be mappings"):
        ElementPolicy(_policy(tmp_path, {"default": ["what"]}))


def test_policy_rejects_unknown_element_keys(tmp_path):
    with pytest.raises(ValueError, match="unknown element policy keys"):
        ElementPolicy(_policy(tmp_path, {"by_priority": {"low": {"verify-unknown": False}}}))


def test_policy_rejects_rule_type_section_below_three(tmp_path):
    data = {"by_rule_type": {"test": {"what": False, "whyItMatters": False, "signals": False}}}
    with pytest.raises(ValueError, match="by_rule_type.test enables fewer than three"):
        ElementPolicy(_policy(tmp_path, data))


def test_empty_policy_file_enables_all_elements(tmp_path):
    path = tmp_path / "empty.yaml"
    path.write_text("")
    enabled = ElementPolicy(path).enabled(_rule_alert())
    assert enabled == dict.fromkeys(("what", "whyItMatters", "signals", "relatedAlerts", "nextStep"), True)


def test_priority_section_overrides_rule_type_section(tmp_path):
    data = {"by_rule_type": {"attack": {"nextStep": False}}, "by_priority": {"low": {"nextStep": True}}}
    enabled = ElementPolicy(_policy(tmp_path, data)).enabled(_rule_alert(rule_type="attack", priority="low"))
    assert enabled["nextStep"] is True


@pytest.mark.parametrize(
    ("rule_type_section", "priority_section"),
    [
        ({"what": False, "whyItMatters": False}, {"signals": False, "relatedAlerts": False}),
        ({"what": False, "signals": False}, {"whyItMatters": False, "relatedAlerts": False}),
    ],
)
def test_combined_rule_type_and_priority_sections_keep_three_elements(
    tmp_path, rule_type_section, priority_section
):
    data = {
        "by_rule_type": {"attack": rule_type_section},
        "by_priority": {"high": priority_section},
    }
    with pytest.raises(ValueError, match=r"by_rule_type\.attack\+by_priority\.high enables fewer than three"):
        ElementPolicy(_policy(tmp_path, data))


def test_combined_rule_type_and_priority_sections_accept_three_enabled(tmp_path):
    data = {
        "by_rule_type": {"attack": {"what": False, "whyItMatters": False}},
        "by_priority": {"high": {"what": True, "signals": False}},
    }
    policy = ElementPolicy(_policy(tmp_path, data))
    enabled = policy.enabled(_rule_alert(rule_type="attack", priority="high"))
    assert sum(enabled.values()) == 3
    assert enabled["what"] is True


# --- intake -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [(None, None), (5, 5.0), (1.5, 1.5), ("  ", None), ("1970-01-01T00:00:10Z", 10.0)],
)
def test_parse_timestamp(value, expected):
    assert parse_timestamp(value) == expected


def test_load_message_file_accepts_list_and_messages_wrapper(tmp_path):
    message = json.loads((FIXTURES / "o5-detection.json").read_text())
    as_list = tmp_path / "list.json"
    as_list.write_text(json.dumps([message, message]))
    wrapped = tmp_path / "wrapped.json"
    wrapped.write_text(json.dumps({"messages": [message]}))
    assert len(load_message_file(as_list)) == 2
    assert len(load_message_file(wrapped)) == 1


def test_load_message_file_rejects_scalar_json(tmp_path):
    path = tmp_path / "scalar.json"
    path.write_text("42")
    with pytest.raises(ValueError, match="unsupported JSON input"):
        load_message_file(path)


def test_load_inputs_skips_readme_and_ground_truth_files():
    alerts = load_inputs([FIXTURES / "d1"])
    assert len(alerts) == len(list((FIXTURES / "d1").rglob("*.stix.json")))


def test_stix_alert_without_observed_data_is_rejected(monkeypatch):
    bundle = json.loads(next((FIXTURES / "d1" / "a3").glob("*.stix.json")).read_text())
    bundle["objects"] = [obj for obj in bundle["objects"] if obj["type"] != "observed-data"]
    monkeypatch.setattr("secanod_xai.intake.validate_contract", lambda *args: None)
    with pytest.raises(ValueError, match="misses x-attack-type or observed-data"):
        parse_stix_rule_alert(bundle, "UC5")


def test_stix_alert_falls_back_to_ip_objects_without_trace_ips(monkeypatch):
    bundle = json.loads(next((FIXTURES / "d1" / "a3").glob("*.stix.json")).read_text())
    for obj in bundle["objects"]:
        if obj["type"] == "observed-data":
            obj.setdefault("extensions", {}).setdefault("x-observed-data-ext", {})["event_trace"] = []
    bundle["objects"] = [obj for obj in bundle["objects"] if obj["type"] not in {"ipv4-addr", "ipv6-addr"}]
    bundle["objects"] += [
        {"type": "ipv4-addr", "id": "ipv4-addr--1", "value": "10.0.0.1"},
        {"type": "ipv4-addr", "id": "ipv4-addr--2", "value": "10.0.0.2"},
    ]
    monkeypatch.setattr("secanod_xai.intake.validate_contract", lambda *args: None)
    alert = parse_stix_rule_alert(bundle, "UC5")
    assert (alert.source_ip, alert.destination_ip) == ("10.0.0.1", "10.0.0.2")


def test_detection_without_envelope_timestamp_uses_window_end(monkeypatch):
    message = json.loads((FIXTURES / "o5-detection.json").read_text())
    message["timestamp"] = None
    message["payload"]["window"]["end"] = "1970-01-01T00:01:00Z"
    monkeypatch.setattr("secanod_xai.intake.validate_contract", lambda *args: None)
    assert parse_message(message).timestamp == 60.0


# --- evidence and root cause ------------------------------------------------------------------


def test_linked_alert_missing_from_memory_becomes_a_reference(config):
    detection = replace(
        _rule_alert("det", kind=AlertKind.DETECTION, label="x"), related_alert_ids=("rule-not-here",)
    )
    evidence = EvidenceBuilder(RuleCatalogue(config.rule_catalogue_path), 300).build(
        detection, InMemoryAlertIndex([detection])
    )
    assert evidence.related_alert_ids == ("rule-not-here",)
    assert evidence.items[-1].evidence_type == "related-alert-ref"


def test_related_alerts_outside_the_window_are_excluded():
    alert = _rule_alert("a", source_ip="10.0.0.1")
    near = _rule_alert("b", source_ip="10.0.0.1", timestamp=150.0)
    far = _rule_alert("c", source_ip="10.0.0.1", timestamp=1000.0)
    other = _rule_alert("d", source_ip="10.9.9.9", timestamp=100.0)
    untimed = _rule_alert("e", source_ip="10.0.0.1", timestamp=None)
    related = InMemoryAlertIndex([alert, near, far, other, untimed]).related(alert, 60)
    assert [item.alert_id for item in related] == ["b", "e"]


def test_unknown_rule_uses_catalogue_unknown_entry(config):
    catalogue = RuleCatalogue(config.rule_catalogue_path)
    assert catalogue.get("verify-unknown") == catalogue.get(None)


def _item(
    evidence_id, rule_id=None, timestamp=None, evidence_type="rule-trace", summary="s", attributes=None
):
    return EvidenceItem(evidence_id, evidence_type, "ref", summary, timestamp, attributes or {}, rule_id)


def test_root_cause_picks_earliest_known_rule_evidence():
    items = (_item("ev-1", "230", 50.0), _item("ev-2", "4", 10.0), _item("ev-3", "4", None))
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(), EvidenceBundle(items, ()))
    assert cause.event == "ev-2"
    assert cause.label == "mitm"


def test_root_cause_uses_detection_label_without_rule_evidence():
    alert = _rule_alert(kind=AlertKind.DETECTION, label="Port Scan", confidence=0.7)
    cause = TemporalRootCauseAnalyser().analyse(alert, EvidenceBundle((_item("ev-1"),), ()))
    assert (cause.label, cause.confidence, cause.event) == ("port-scan", 0.7, "ev-1")


def test_root_cause_is_unknown_without_rule_evidence_or_label():
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(), EvidenceBundle((_item("ev-1", "999"),), ()))
    assert cause.label == "unknown"
    assert cause.confidence is None


def test_connection_flood_without_access_evidence_keeps_its_label():
    cause = TemporalRootCauseAnalyser().analyse(
        _rule_alert(rule_id="56"), EvidenceBundle((_item("ev-1", "56", 1.0),), ())
    )
    assert cause.label == "connection-flood"


def test_rule56_catalogue_metadata_mentioning_ocpp_does_not_relabel(config):
    # Regression for G12-08: the fixed rule-56 catalogue text mentions OCPP and
    # WebSocket session attempts, which must not relabel a plain flood.
    alert = _rule_alert("a3", rule_id="56", rule_description="Probable SYN flooding attack")
    evidence = EvidenceBuilder(RuleCatalogue(config.rule_catalogue_path), 300).build(
        alert, InMemoryAlertIndex([alert])
    )
    assert any(item.evidence_type == "rule-metadata" for item in evidence.items)
    cause = TemporalRootCauseAnalyser().analyse(alert, evidence)
    assert cause.label == "connection-flood"


def test_connection_flood_with_rejected_ocpp_session_is_unauthorised_access():
    items = (
        _item("ev-1", "56", 1.0),
        _item(
            "ev-2",
            "56",
            2.0,
            attributes={"http.status_code": 401, "websocket.path": "/ocpp/cp-01"},
        ),
    )
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(rule_id="56"), EvidenceBundle(items, ()))
    assert cause.label == "unauthorised-access-connection-flood"


def test_ocpp_protocol_keyed_trace_attributes_do_not_relabel():
    # Regression for G12-08 review: ordinary OCPP traffic carries protocol-keyed
    # attributes such as OCPP_EXAMPLE.action on every session; the bare mention
    # of the protocol is not evidence of rejected session establishment.
    items = (
        _item("ev-1", "56", 1.0),
        _item(
            "ev-2",
            "230",
            2.0,
            evidence_type="related-rule-trace",
            attributes={"OCPP_EXAMPLE.message_type_id": 2, "OCPP_EXAMPLE.action": "Heartbeat"},
        ),
    )
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(rule_id="56"), EvidenceBundle(items, ()))
    assert cause.label == "connection-flood"


def test_rule56_correlated_with_heartbeat_fixture_does_not_relabel(config):
    # Regression for G12-08 review: a plain rule-56 flood correlated with the
    # public A3 heartbeat-flood alert must not be relabelled unauthorised access;
    # the related trace holds ordinary OCPP heartbeat fields and no rejection evidence.
    heartbeat = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    flood = replace(
        _rule_alert(
            "flood-56",
            rule_id="56",
            rule_description="Probable SYN flooding attack",
            timestamp=heartbeat.timestamp - 5,
            source_ip=heartbeat.source_ip,
            destination_ip=heartbeat.destination_ip,
        ),
        trace=(
            TraceEvent(
                timestamp=heartbeat.timestamp - 5,
                description="TCP SYN packet",
                attributes={"tcp.flags": 2, "ip.src": heartbeat.source_ip, "tcp.dest_port": 9000},
            ),
        ),
    )
    index = InMemoryAlertIndex([flood, heartbeat])
    evidence = EvidenceBuilder(RuleCatalogue(config.rule_catalogue_path), 300).build(flood, index)
    assert any(item.evidence_type == "related-rule-trace" for item in evidence.items)
    assert not any(
        key.lower().startswith("http.status") for item in evidence.items for key in item.attributes
    )
    cause = TemporalRootCauseAnalyser().analyse(flood, evidence)
    assert cause.label == "connection-flood"


def test_bare_websocket_path_without_rejection_does_not_relabel():
    # A WebSocket/OCPP path attribute documents the session protocol, not a rejection.
    items = (
        _item("ev-1", "56", 1.0),
        _item("ev-2", "56", 2.0, attributes={"websocket.path": "/ocpp/cp-01", "tcp.flags": 2}),
    )
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(rule_id="56"), EvidenceBundle(items, ()))
    assert cause.label == "connection-flood"


def test_rejected_ocpp_session_attributes_relabel():
    # Explicit rejection attributes on OCPP/WebSocket session evidence are a
    # rejected session establishment even without an HTTP status attribute.
    items = (
        _item("ev-1", "56", 1.0),
        _item(
            "ev-2",
            "56",
            2.0,
            attributes={"websocket.path": "/ocpp/cp-09", "ocpp.boot_notification_status": "Rejected"},
        ),
    )
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(rule_id="56"), EvidenceBundle(items, ()))
    assert cause.label == "unauthorised-access-connection-flood"


def test_http_status_rejection_alone_relabels_rule56():
    items = (
        _item("ev-1", "56", 1.0),
        _item("ev-2", "56", 2.0, attributes={"http.status_code": 404}),
    )
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(rule_id="56"), EvidenceBundle(items, ()))
    assert cause.label == "unauthorised-access-connection-flood"


def test_rejected_websocket_handshake_relabels():
    items = (
        _item("ev-1", "56", 1.0),
        _item("ev-2", "56", 2.0, attributes={"websocket.handshake_status": "rejected"}),
    )
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(rule_id="56"), EvidenceBundle(items, ()))
    assert cause.label == "unauthorised-access-connection-flood"


def test_non_session_ocpp_operation_rejection_does_not_relabel():
    # Regression for G12-08 review cycle 2: a rejected ordinary OCPP command
    # inside an established session (here RemoteStartTransaction) is not
    # evidence of rejected session establishment.
    items = (
        _item("ev-1", "56", 1.0),
        _item(
            "ev-2",
            "56",
            2.0,
            attributes={"OCPP_EXAMPLE.action": "RemoteStartTransaction", "OCPP_EXAMPLE.status": "Rejected"},
        ),
    )
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(rule_id="56"), EvidenceBundle(items, ()))
    assert cause.label == "connection-flood"


def test_rejection_text_without_session_establishment_context_does_not_relabel():
    # Rejection text in generic fields is not session-establishment evidence,
    # even when the same item references the OCPP/WebSocket protocol.
    for attributes in (
        {"tcp.flags": 2, "error": "connection rejected by peer"},
        {"websocket.path": "/ocpp/cp-01", "error": "connection rejected by peer"},
    ):
        items = (
            _item("ev-1", "56", 1.0),
            _item("ev-2", "56", 2.0, attributes=attributes),
        )
        cause = TemporalRootCauseAnalyser().analyse(_rule_alert(rule_id="56"), EvidenceBundle(items, ()))
        assert cause.label == "connection-flood", attributes


def test_negated_or_non_rejected_session_outcomes_do_not_relabel():
    # Only affirmative rejection outcomes count: accepted, pending, negated or
    # boolean-false outcomes of session establishment must not relabel.
    for attributes in (
        {"ocpp.boot_notification_status": "Accepted"},
        {"ocpp.boot_notification_status": "Pending"},
        {"ocpp.boot_notification_status": "not rejected"},
        {"websocket.handshake_status": "established"},
        {"websocket.handshake_rejected": False},
    ):
        items = (
            _item("ev-1", "56", 1.0),
            _item("ev-2", "56", 2.0, attributes=attributes),
        )
        cause = TemporalRootCauseAnalyser().analyse(_rule_alert(rule_id="56"), EvidenceBundle(items, ()))
        assert cause.label == "connection-flood", attributes


def test_flood_rejected_session_evidence_needs_rule56_alert():
    # Rejected-session trace alone is not enough: the alert itself must be a rule-56 flood.
    items = (
        _item("ev-1", "56", 1.0),
        _item("ev-2", None, 2.0, attributes={"http.status_code": 401}),
    )
    cause = TemporalRootCauseAnalyser().analyse(_rule_alert(), EvidenceBundle(items, ()))
    assert cause.label == "connection-flood"


# --- template, report, contracts, gateway stub ------------------------------------------------


def test_template_generator_omits_disabled_elements(config):
    alert = load_inputs([FIXTURES / "d1" / "a3"])[0]
    evidence = EvidenceBuilder(RuleCatalogue(config.rule_catalogue_path), 300).build(
        alert, InMemoryAlertIndex([alert])
    )
    cause = TemporalRootCauseAnalyser().analyse(alert, evidence)
    enabled = {
        "what": False,
        "whyItMatters": False,
        "signals": True,
        "relatedAlerts": False,
        "nextStep": False,
    }
    elements = TemplateGenerator(
        RuleCatalogue(config.rule_catalogue_path),
        PlaybookMapper(
            PlaybookCatalogue(config.playbook_catalogue_path), RuleCatalogue(config.rule_catalogue_path)
        ),
    ).generate(alert, evidence, cause, enabled)
    assert set(elements) == {"signals"}


def test_detection_template_without_indicators_names_the_detection_evidence(config):
    alert = _rule_alert(kind=AlertKind.DETECTION, label="x")
    evidence = EvidenceBundle((_item("ev-1", evidence_type="detection"),), ())
    cause = TemporalRootCauseAnalyser().analyse(alert, evidence)
    elements = TemplateGenerator(
        RuleCatalogue(config.rule_catalogue_path),
        PlaybookMapper(
            PlaybookCatalogue(config.playbook_catalogue_path), RuleCatalogue(config.rule_catalogue_path)
        ),
    ).generate(alert, evidence, cause, {})
    assert "supported by the detection evidence" in elements["whyItMatters"]
    assert elements["signals"][0]["evidenceId"] == "ev-1"


def test_write_report_files_creates_json_and_html(service, tmp_path):
    report = service.process_alerts(load_inputs([FIXTURES / "d1" / "a3"]))[0]
    json_path, html_path = write_report_files(report, tmp_path / "nested")
    report_id = report["payload"]["reportId"]
    assert json_path.name == f"{report_id}.json"
    assert json.loads(json_path.read_text()) == report
    assert html_path.read_text().lstrip().startswith("<")


def test_contract_error_names_the_failing_path():
    with pytest.raises(ContractValidationError, match="xai-report-o3.schema.json validation failed at"):
        validate_contract({"eventType": "XaiReportGenerated"}, "xai-report-o3.schema.json")
