import json

import pytest

from secanod_llm_engine.ingest.flows import (
    iter_ocpp_app_csv_chunks,
    load_cicflow_csv,
    load_ocpp_app_csv,
)
from secanod_llm_engine.ingest.mmt import parse_mmt_jsonl


def test_load_ocpp_app_csv_has_two_independent_signal_types():
    events = load_ocpp_app_csv("data/golden/v0/ocpp16-app-layer-combined-test.csv.gz")
    assert events
    assert {event.signal_type for event in events} == {"network_flow", "application_behavior"}
    assert all(event.dataset_classification == "public" for event in events)
    heartbeat = [
        e
        for e in events
        if e.label == "cyberattack_ocpp16_dos_flooding_heartbeat"
        and e.signal_type == "application_behavior"
    ]
    assert heartbeat
    assert all(e.attributes["flow_total_ocpp16_heartbeat_packets"] > 10 for e in heartbeat)


def test_mmt_security_and_session_fixture():
    security = parse_mmt_jsonl("tests/fixtures/mmt/mmt-security-synscan-sample.jsonl")
    alerts = [event for event in security if event.signal_type == "rule_alert"]
    flows = [event for event in security if event.signal_type == "network_flow"]
    assert alerts and flows
    assert alerts[0].attributes["rule_id"] == 40
    assert "verdict" in alerts[0].attributes

    event_sample = parse_mmt_jsonl("tests/fixtures/mmt/mmt-event-session-sample.jsonl")
    assert any(event.source_type == "mmt_event" for event in event_sample)
    assert any(event.source_type == "mmt_session" for event in event_sample)


def test_mmt_ocpp_session_report_propagates_documented_plugin_protocol():
    events = parse_mmt_jsonl("tests/fixtures/mmt/mmt-ocpp-heartbeat-alert-sample.jsonl")
    sessions = [event for event in events if event.source_type == "mmt_session"]
    assert sessions
    assert all(event.attributes["protocol"] == "OCPP_EXAMPLE" for event in sessions)
    assert sessions[0].attributes["protocol_hierarchy"] == "99.178.354.993"


def test_mmt_session_without_documented_plugin_has_no_protocol_attribute():
    events = parse_mmt_jsonl("tests/fixtures/mmt/mmt-security-synscan-sample.jsonl")
    sessions = [event for event in events if event.source_type == "mmt_session"]
    assert sessions
    assert all("protocol" not in event.attributes for event in sessions)


def write_lines(tmp_path, *lines):
    path = tmp_path / "report.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


SESSION = [100, 3, "probe", 1700000000.5] + [0] * 4 + [1, 900, 450, 7] + [0] * 6
SESSION += [1700000000.0, "10.0.0.5", "10.0.0.9", 0, 0, 0, 80, 51000]
SESSION[6] = "99.178.354"


def test_mmt_session_report_fields_and_report_time_coverage(tmp_path):
    no_start = list(SESSION)
    no_start[18] = 0
    events = parse_mmt_jsonl(write_lines(tmp_path, json.dumps(SESSION), json.dumps(no_start)))
    first, second = events
    assert first.source_type == "mmt_session"
    assert first.entity_ip == "10.0.0.5"
    assert first.attributes["packet_count"] == 7.0
    assert first.attributes["server_port"] == 80.0
    assert first.timestamp.timestamp() == 1700000000.5
    assert first.coverage_start is not None
    assert first.coverage_start.timestamp() == 1700000000.0
    assert first.coverage_end is not None
    assert first.coverage_end.timestamp() == 1700000000.5
    assert second.timestamp.timestamp() == 1700000000.5
    assert second.coverage_start is None
    assert second.coverage_end is not None
    assert second.coverage_end.timestamp() == 1700000000.5


def test_mmt_enveloped_and_string_reports_are_unwrapped(tmp_path):
    raw = [1000, 3, "probe", 1700000000.0, "ip-event", "10.0.0.1", 0, "10.0.0.1", "99.178"]
    lines = [
        json.dumps({"payload": {"report": raw}}),
        json.dumps({"payload": json.dumps(raw)}),
        "",
    ]
    events = parse_mmt_jsonl(write_lines(tmp_path, *lines), uc="UC3")
    assert len(events) == 2
    assert all(event.uc == "UC3" and event.entity_ip == "10.0.0.1" for event in events)
    assert events[0].attributes["meta.proto_hierarchy"] == "99.178"


def test_mmt_unknown_event_name_uses_trigger_as_entity(tmp_path):
    raw = [1000, 3, "probe", 1700000000.0, "other-event", "10.9.9.9"]
    (event,) = parse_mmt_jsonl(write_lines(tmp_path, json.dumps(raw)))
    assert event.entity_ip == "10.9.9.9"
    assert event.attributes == {"trigger": "10.9.9.9"}


def test_mmt_event_report_maps_documented_proto_hierarchy_leaf(tmp_path):
    raw = [1000, 3, "probe", 1700000000.0, "ip-event", "10.0.0.1", 0, "10.0.0.1", "99.178.354.993"]
    (event,) = parse_mmt_jsonl(write_lines(tmp_path, json.dumps(raw)))
    assert event.attributes["meta.proto_hierarchy"] == "99.178.354.993"
    assert event.attributes["protocol"] == "OCPP_EXAMPLE"


@pytest.mark.parametrize("hierarchy", ["99.178.354.0", "99.178.376.85", "99.178.354", ""])
def test_mmt_event_report_ignores_unmapped_proto_hierarchy_leaf(tmp_path, hierarchy):
    raw = [1000, 3, "probe", 1700000000.0, "ip-event", "10.0.0.1", 0, "10.0.0.1", hierarchy]
    (event,) = parse_mmt_jsonl(write_lines(tmp_path, json.dumps(raw)))
    assert "protocol" not in event.attributes


def test_mmt_security_alert_tolerates_malformed_details(tmp_path):
    raw = [10, 3, "probe", 1700000000.0, 41, "detected", "attack", "d", {"e": "x", "f": {}}]
    not_dict = [10, 3, "probe", 1700000000.0, 42, "detected", "attack", "d", []]
    events = parse_mmt_jsonl(write_lines(tmp_path, json.dumps(raw), json.dumps(not_dict)))
    assert [event.attributes["rule_id"] for event in events] == [41, 42]
    assert all(event.entity_ip == "unknown" for event in events)


def test_mmt_security_alert_falls_back_to_destination_ip(tmp_path):
    details = {"event_1": {"attributes": [["ip.dst", "10.0.0.7"], ["bad"]]}}
    raw = [10, 3, "probe", 1700000000.0, 40, "detected", "attack", "d", details]
    (event,) = parse_mmt_jsonl(write_lines(tmp_path, json.dumps(raw)))
    assert event.entity_ip == "10.0.0.7"


def test_mmt_native_probe_csv_fixture_is_parsed():
    events = parse_mmt_jsonl("tests/fixtures/mmt/mmt-native-probe-sample.csv")
    alerts = [event for event in events if event.source_type == "mmt_security"]
    sessions = [event for event in events if event.source_type == "mmt_session"]
    assert len(alerts) == 1
    assert len(sessions) == 2
    assert alerts[0].attributes["rule_id"] == 69
    assert alerts[0].entity_ip == "50.246.62.33"
    assert alerts[0].attributes["verdict"] == "detected"
    assert [session.attributes["packet_count"] for session in sessions] == [3.0, 1.0]


def test_mmt_csv_ip_event_line_is_parsed(tmp_path):
    line = '1000,3,"probe",1700000000.0,ip-event,10.0.0.1,0,10.0.0.1,99.178'
    (event,) = parse_mmt_jsonl(write_lines(tmp_path, line))
    assert event.source_type == "mmt_event"
    assert event.entity_ip == "10.0.0.1"
    assert event.attributes["arp.ar_hln"] == 0
    assert event.attributes["meta.proto_hierarchy"] == "99.178"


@pytest.mark.parametrize(
    "line",
    [
        "100,3,probe,1700000000.0",
        '10,3,"probe",1700000000.0,40,"detected","attack","description",not-json',
    ],
)
def test_mmt_malformed_csv_lines_are_counted_and_rejected(tmp_path, line):
    path = write_lines(tmp_path, json.dumps(SESSION), line)
    with pytest.raises(ValueError, match="1 MMT report lines could not be parsed"):
        parse_mmt_jsonl(path)


@pytest.mark.parametrize(
    "line",
    [
        "not json",
        json.dumps({"no": "payload"}),
        json.dumps([1000, 3, "probe"]),
        json.dumps([555, 3, "probe", 1700000000.0]),
        json.dumps([10, 3, "probe", 1700000000.0, {"x": 1}, "v", "t", "d", {}]),
    ],
)
def test_mmt_unparsable_lines_are_counted_and_rejected(tmp_path, line):
    path = write_lines(tmp_path, json.dumps(SESSION), line)
    with pytest.raises(ValueError, match="1 MMT report lines could not be parsed"):
        parse_mmt_jsonl(path)


@pytest.mark.parametrize("timestamp", ["Infinity", "1e300", "-Infinity"])
def test_mmt_out_of_range_timestamp_is_counted_as_unparsable(tmp_path, timestamp):
    line = f'[10, 3, "probe", {timestamp}, 40, "detected", "attack", "d", {{}}]'
    with pytest.raises(ValueError, match="could not be parsed"):
        parse_mmt_jsonl(write_lines(tmp_path, line))


APP_HEADER = "flow_id,src_ip,dst_ip,src_port,dst_port,flow_start_timestamp,total_flow_packets,label"


def test_iter_ocpp_app_csv_chunks_matches_full_load(tmp_path):
    path = tmp_path / "flows.csv"
    rows = [
        f"f{i},10.0.0.1,10.0.0.2,5000,9000,{1700000000000000 + i * 1000000},10,normal"
        for i in range(7)
    ]
    path.write_text(APP_HEADER + "\n" + "\n".join(rows) + "\n", encoding="utf-8")

    chunks = list(iter_ocpp_app_csv_chunks(path, chunk_size=3))

    assert [len(chunk) for chunk in chunks] == [6, 6, 2]
    assert [event for chunk in chunks for event in chunk] == load_ocpp_app_csv(path)


def test_iter_ocpp_app_csv_chunks_rejects_non_positive_size(tmp_path):
    path = tmp_path / "flows.csv"
    path.write_text(APP_HEADER + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="chunk size must be positive"):
        list(iter_ocpp_app_csv_chunks(path, chunk_size=0))


def test_ocpp_app_csv_plain_file_defaults_missing_values(tmp_path):
    path = tmp_path / "flows.csv"
    path.write_text("﻿" + APP_HEADER + "\n,,,,,1700000000000000,abc,\n", encoding="utf-8")
    network, application = load_ocpp_app_csv(path, uc="UC1")
    assert network.uc == "UC1"
    assert network.entity_ip == "unknown"
    assert network.label is None
    assert network.attributes["flow_id"] == "unknown"
    assert network.attributes["total_flow_packets"] == 0.0
    assert network.timestamp.timestamp() == 1700000000.0
    assert application.signal_type == "application_behavior"
    assert network.event_id != application.event_id


def test_cicflow_csv_parses_both_timestamp_formats(tmp_path):
    path = tmp_path / "cic.csv"
    path.write_text(
        "Flow ID,Src IP,Dst IP,Timestamp,Flow Duration,Label\n"
        "f1,10.0.0.1,10.0.0.2,2026-01-01 00:00:01.500000,12,BENIGN\n"
        "f2,,10.0.0.2,2026-01-01 00:00:02,x,\n",
        encoding="utf-8",
    )
    first, second = load_cicflow_csv(path)
    assert first.source_type == "cicflowmeter"
    assert first.attributes["Flow Duration"] == 12.0
    assert first.label == "BENIGN"
    assert first.timestamp.microsecond == 500000
    assert second.entity_ip == "unknown"
    assert second.attributes["Flow Duration"] == 0.0
    assert second.label is None


def test_cicflow_csv_rejects_unknown_timestamp_format(tmp_path):
    path = tmp_path / "cic.csv"
    path.write_text("Flow ID,Timestamp\nf1,01/01/2026 00:00\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported CICFlowMeter timestamp"):
        load_cicflow_csv(path)
