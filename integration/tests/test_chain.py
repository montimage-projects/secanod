from __future__ import annotations

import csv
import importlib.util
import json
import os
import shlex
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from conftest import (
    DETECTIONS_TOPIC,
    EVENT_STORE_URL,
    EVENTS_TOPIC,
    FEEDBACK_TOPIC,
    GATEWAY_URL,
    OUTBOUND_ALERTS_TOPIC,
    UC,
    XAI_TOPIC,
    bundle_rule_id,
    container_logs,
    container_restart_count,
    container_state,
    docker_exec_text,
    kafka_messages,
    validate_documented_input_event,
    validate_documented_output_event,
    validate_documented_xai_report,
    wait_container_success,
    wait_until,
)
from stix2validator import ValidationOptions, validate_instance

# Deliberately non-secret default test credential; the deployment stores only its digest.
# Make-derived runs may replace it through the environment so the key exists only at run time.
TEST_ONLY_API_KEY = os.environ.get("SECANOD_INT_TEST_API_KEY", "integration-test-only-not-a-secret")
AUTH_HEADERS = {"X-API-Key": TEST_ONLY_API_KEY}


def _alert_id(bundle: dict) -> str:
    return str(bundle["id"])


def _probe_events_producer():
    path = Path(__file__).parents[1] / "probe-events" / "produce.py"
    spec = importlib.util.spec_from_file_location("probe_events_produce", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _input_report_row(message: dict) -> list[str]:
    """Return one Engine input report as CSV fields, whether it arrived as the
    probe's verbatim CSV string or the synthetic producer's JSON array."""

    report = message["payload"]["report"]
    if isinstance(report, str):
        return next(csv.reader([report], strict=True))
    return [str(field) for field in report]


def _report_entity(row: list[str]) -> str:
    """Return the entity the Engine attributes the report to (ingest/mmt.py)."""

    if row[0] == "100":
        return row[19]
    # type-1000 ip-event: attributes start at index 6 in the documented order
    # arp.ar_hln, ip.src, meta.proto_hierarchy; the Engine falls back to the
    # trigger field at index 5 when ip.src is absent.
    attributes: dict[str, str] = {}
    if row[4] == "ip-event":
        names = ("arp.ar_hln", "ip.src", "meta.proto_hierarchy")
        attributes = {
            name: row[6 + offset] for offset, name in enumerate(names) if len(row) > 6 + offset
        }
    return attributes.get("ip.src") or row[5]


def test_engine_input_reports_share_entity_across_warmup_windows(engine_input: dict) -> None:
    # Engine warm-up contract (secanod-llm-engine #55, detection/history.py):
    # network evidence needs at least MIN_BASELINE_WINDOWS = 3 complete learned
    # canonical 10-second windows per (uc, entity_ip) and signal; the burst
    # must be a positive deviation against that baseline; and a streaming
    # window is complete only when the event-time watermark passes its end
    # (streaming.py), so evidence must follow the burst window. The capture
    # fixture and the synthetic producer are built to that contract; this test
    # asserts it from the published reports so a fixture regression fails here
    # instead of surfacing only as a missing detection.
    families: dict[str, dict[int, list[list[str]]]] = {"100": {}, "1000": {}}
    session_entities: set[str] = set()
    for message in engine_input["events"]:
        row = _input_report_row(message)
        report_type = row[0]
        assert report_type in families, f"unexpected Engine input report id {report_type}"
        entity = _report_entity(row)
        if report_type == "100":
            session_entities.add(entity)
        window = int(float(row[3])) // 10
        families[report_type].setdefault(window, []).append(row)
    assert len(session_entities) == 1, (
        f"the warm-up contract needs one shared session entity, got {sorted(session_entities)}"
    )
    # Only the shared entity's reports count toward its warm-up contract; the
    # probe also reports the peer's packets under the peer entity.
    shared = next(iter(session_entities))
    windows_1000: dict[int, list[list[str]]] = {}
    for index, rows in families["1000"].items():
        own = [row for row in rows if _report_entity(row) == shared]
        if own:
            windows_1000[index] = own
    families["1000"] = windows_1000
    for report_type, windows in families.items():
        volumes = {
            index: (
                sum(float(row[8]) + float(row[9]) for row in rows)
                if report_type == "100"
                else float(len(rows))
            )
            for index, rows in windows.items()
        }
        burst = max(volumes, key=lambda index: (volumes[index], index))
        baseline_windows = [index for index in windows if index < burst]
        assert len(baseline_windows) >= 3, (
            f"report id {report_type}: fewer than 3 distinct canonical baseline windows "
            f"precede the burst window ({sorted(windows)})"
        )
        assert any(index > burst for index in windows), (
            f"report id {report_type}: no evidence follows burst window {burst}, so the "
            "event-time watermark never proves that window complete"
        )


def test_stack_is_healthy_and_probe_publishes_stix_alerts(
    client: httpx.Client, probe_alerts: list[dict], engine_input: dict
) -> None:
    gateway = client.get(f"{GATEWAY_URL}/v1/health")
    store = client.get(f"{EVENT_STORE_URL}/v1/health")
    assert gateway.status_code == 200, gateway.text
    assert store.status_code == 200, store.text
    assert gateway.json()["status"] == "up", gateway.json()
    assert probe_alerts, "the STIX/Kafka mmt-probe produced no alert"
    assert {bundle_rule_id(bundle) for bundle in probe_alerts} == {"230"}
    assert engine_input["manifest"]["topic"] == EVENTS_TOPIC
    assert len(engine_input["events"]) == engine_input["manifest"]["produced"] > 0
    assert set(engine_input["manifest"]["reportTypes"]) == {100, 1000}
    assert engine_input["manifest"]["stockMmtSecurityReports"] == 0


def test_probe_replay_exits_cleanly_without_restart() -> None:
    state = container_state("secanod-int-mmt-stix")
    assert state.get("Status") == "exited", f"unexpected probe container state: {state}"
    assert int(state.get("ExitCode", -1)) == 0, (
        f"mmt-probe exited with {state.get('ExitCode')}: {container_logs('secanod-int-mmt-stix')}"
    )
    assert container_restart_count("secanod-int-mmt-stix") == 0
    assert not state.get("OOMKilled", False)
    assert not state.get("Error")


def test_artifact_copy_rerun_is_idempotent_while_plugin_is_mapped() -> None:
    wait_container_success("secanod-int-mmt-artifacts", timeout=30)
    reader = "secanod-int-mmap-reader"
    plugin = "/opt/mmt/plugins/libmmt_tcpip.so"
    subprocess.run(["docker", "rm", "-f", reader], check=False, capture_output=True)
    started = subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            reader,
            "--network",
            "none",
            "-v",
            "secanod-int_mmt-plugin-artifacts:/opt/mmt/plugins:ro",
            "--entrypoint",
            "/bin/sh",
            "secanod-int-mmt-stix:local",
            "-c",
            "LD_PRELOAD=/opt/mmt/dpi/lib/libmmt_core.so:/opt/mmt/plugins/libmmt_tcpip.so sleep 120",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert started.returncode == 0, started.stderr.strip()
    try:
        def plugin_is_mapped() -> bool:
            result = subprocess.run(
                [
                    "docker",
                    "exec",
                    reader,
                    "sh",
                    "-c",
                    "grep -q '/opt/mmt/plugins/libmmt_tcpip.so' /proc/[0-9]*/maps 2>/dev/null",
                ],
                check=False,
                capture_output=True,
            )
            return result.returncode == 0

        wait_until(plugin_is_mapped, timeout=5, interval=0.2)
        inode_before = docker_exec_text(reader, ["stat", "-c", "%i", plugin]).strip()
        size_before = docker_exec_text(reader, ["stat", "-c", "%s", plugin]).strip()
        ctime_before = docker_exec_text(reader, ["stat", "-c", "%z", plugin]).strip()
        completed_before = container_logs("secanod-int-mmt-artifacts", tail=200).count(
            "population complete"
        )

        compose = subprocess.run(
            ["docker", "compose", "-f", "compose.yaml", "up", "-d", "mmt-artifacts"],
            cwd=Path(__file__).parents[1],
            check=False,
            capture_output=True,
            text=True,
        )
        assert compose.returncode == 0, compose.stderr.strip()

        def copy_rerun_finished() -> bool:
            return (
                container_logs("secanod-int-mmt-artifacts", tail=200).count("population complete")
                > completed_before
            )

        wait_until(copy_rerun_finished, timeout=30)
        state = container_state(reader)
        assert state.get("Status") == "running", f"mapped reader exited during artifact re-run: {state}"
        assert docker_exec_text(reader, ["stat", "-c", "%i", plugin]).strip() == inode_before
        assert docker_exec_text(reader, ["stat", "-c", "%s", plugin]).strip() == size_before
        assert docker_exec_text(reader, ["stat", "-c", "%z", plugin]).strip() == ctime_before
        assert plugin_is_mapped()
        leftovers = docker_exec_text(
            reader, ["sh", "-c", "find /opt/mmt/plugins -name '.mmt-artifact.*' -print"]
        ).strip()
        assert not leftovers, f"atomic copy left temporary files: {leftovers}"
    finally:
        subprocess.run(["docker", "rm", "-f", reader], check=False, capture_output=True)


def test_rule_alerts_produced_equal_accepted_equal_stored(
    client: httpx.Client, probe_alerts: list[dict]
) -> None:
    produced_ids = {_alert_id(item) for item in probe_alerts}

    def relayed_and_stored() -> bool:
        outbound = {_alert_id(item) for item in kafka_messages(OUTBOUND_ALERTS_TOPIC, timeout=0.8)}
        stored = client.get(f"{EVENT_STORE_URL}/v1/alerts", params={"uc": UC}).json().get("items", [])
        stored_ids = {str(item["bundle"]["id"]) for item in stored}
        return produced_ids <= outbound and produced_ids <= stored_ids

    wait_until(relayed_and_stored, timeout=30)
    outbound_messages = kafka_messages(OUTBOUND_ALERTS_TOPIC)
    outbound_ids = [_alert_id(item) for item in outbound_messages]
    stored_items = client.get(f"{EVENT_STORE_URL}/v1/alerts", params={"uc": UC}).json()["items"]
    stored_ids = [str(item["bundle"]["id"]) for item in stored_items]

    assert len(outbound_ids) == len(produced_ids), "Gateway accepted count differs from probe alert count"
    assert len(stored_ids) == len(produced_ids), "Event Store stored count differs from probe alert count"
    assert set(outbound_ids) == produced_ids
    assert set(stored_ids) == produced_ids


def test_engine_consumes_events_and_publishes_detections(engine_input: dict) -> None:
    # Current contract: `consume` reads envelope-form MMT reports from secanod.int.events
    # and publishes schema-valid AnomalyClassified envelopes on secanod.int.detections
    # (secanod-llm-engine README.md:67-88); its consumer starts at earliest
    # (src/secanod_llm_engine/streaming.py:56-64).
    expected_ids = {str(message.get("eventId")) for message in engine_input["events"]}
    events = [
        message
        for message in kafka_messages(EVENTS_TOPIC, timeout=0.8)
        if str(message.get("eventId")) in expected_ids
    ]
    assert len(events) == len(engine_input["events"])
    messages = kafka_messages(DETECTIONS_TOPIC, timeout=8)
    assert messages, (
        "documented envelope-form input is present on secanod.int.events, but no "
        "schema-documented detection envelope appeared on secanod.int.detections"
    )
    for message in messages:
        validate_documented_output_event(message)


def test_engine_consumes_real_probe_envelopes_and_publishes_detections(engine_input: dict) -> None:
    # The generated capture supplies the Engine warm-up contract asserted by
    # test_engine_input_reports_share_entity_across_warmup_windows: shared
    # entity, >=3 baseline canonical windows, a burst and trailing evidence.
    if engine_input["mode"] != "probe-files":
        pytest.skip("real probe reports are disabled in this synthetic-input run; run `make test-probe-events`")
    manifest = engine_input["manifest"]
    expected_ids = set(manifest["eventIds"])
    events = [
        message
        for message in kafka_messages(EVENTS_TOPIC, timeout=0.8)
        if message.get("eventId") in expected_ids
    ]
    assert len(events) == len(expected_ids) == manifest["produced"]
    assert {int(message["payload"]["report"].split(",", 1)[0]) for message in events} == {100, 1000}
    assert all(isinstance(message["payload"]["report"], str) for message in events)
    assert all(message.get("eventType") == "MmtReport" for message in events)
    assert all(message.get("specVersion") == "1.0" for message in events)
    for message in events:
        validate_documented_input_event(message)
        row = next(csv.reader([message["payload"]["report"]], strict=True))
        expected_timestamp = datetime.fromtimestamp(float(row[3]), UTC).isoformat(
            timespec="microseconds"
        ).replace("+00:00", "Z")
        assert message["timestamp"] == expected_timestamp
        assert row[1].strip() and row[1].strip() in str(message["eventSource"])

    producer = _probe_events_producer()
    sample_report = str(events[0]["payload"]["report"])
    repeated_entries = [
        ("repeated_0_data.csv", 1, sample_report),
        ("repeated_0_data.csv", 2, sample_report),
    ]
    first_messages, first_dropped = producer.messages_from_reports(repeated_entries, replay_id="replay-a")
    second_messages, second_dropped = producer.messages_from_reports(repeated_entries, replay_id="replay-a")
    other_replay_messages, other_replay_dropped = producer.messages_from_reports(
        repeated_entries, replay_id="replay-b"
    )
    assert first_dropped == second_dropped == other_replay_dropped == 0
    first_ids = [str(message["eventId"]) for message in first_messages]
    assert len(set(first_ids)) == 2, "identical report text at distinct positions still needs unique eventIds"
    assert first_ids == [str(message["eventId"]) for message in second_messages]
    assert set(first_ids).isdisjoint(
        str(message["eventId"]) for message in other_replay_messages
    ), "eventIds must identify this replay rather than a previous replay"
    assert producer.report_fields('1000,3,"source",1700000000.0,"ip-event","198.18.0.1"') is None

    report_directory = shlex.quote(str(manifest["reportDirectory"]))
    native_output = docker_exec_text(
        "secanod-int-probe-events", ["sh", "-c", f"cat {report_directory}/*_data.csv"]
    )
    native_reports = [
        line for line in native_output.splitlines() if line.startswith(("100,", "1000,"))
    ]
    assert sorted(message["payload"]["report"] for message in events) == sorted(native_reports)

    def detection_available() -> bool:
        return bool(kafka_messages(DETECTIONS_TOPIC, timeout=0.8))

    wait_until(detection_available, timeout=12)
    detections = kafka_messages(DETECTIONS_TOPIC)
    for detection in detections:
        validate_documented_output_event(detection)
    assert any(
        {"network_event", "network_flow"}
        <= {str(item.get("signal")) for item in detection.get("payload", {}).get("indicators", [])}
        for detection in detections
    ), "no O5 detection correlates the real probe event and session evidence"


def test_xai_produces_one_report_per_rule_alert(probe_alerts: list[dict]) -> None:
    expected = {_alert_id(item) for item in probe_alerts}

    def reports_available() -> bool:
        reports = kafka_messages(XAI_TOPIC, timeout=0.8)
        refs = {str(item.get("payload", {}).get("alertRef")) for item in reports}
        return expected <= refs

    wait_until(reports_available, timeout=30)
    reports = kafka_messages(XAI_TOPIC)
    for report in reports:
        validate_documented_xai_report(report)
    rule_alert_reports = [
        item for item in reports if str(item.get("payload", {}).get("alertRef")) in expected
    ]
    refs = [str(item["payload"]["alertRef"]) for item in rule_alert_reports]
    assert len(refs) == len(expected), "XAI rule-alert report count differs from rule-alert count"
    assert set(refs) == expected
    assert all(item.get("eventType") == "XaiReportGenerated" for item in rule_alert_reports)
    assert all(len(item.get("payload", {}).get("elements", {})) >= 3 for item in rule_alert_reports)


def test_xai_report_is_reachable_from_the_alert_through_gateway(
    client: httpx.Client, probe_alerts: list[dict]
) -> None:
    alert_id = _alert_id(probe_alerts[0])
    reports = kafka_messages(XAI_TOPIC, timeout=5)
    matching = [
        item for item in reports if str(item.get("payload", {}).get("alertRef")) == alert_id
    ]
    assert matching, f"no XAI report for rule alert {alert_id} on secanod.int.xai"
    report_id = str(matching[0]["payload"]["reportId"])

    def linked_from_alert() -> bool:
        alert = client.get(f"{GATEWAY_URL}/v1/alerts/{alert_id}")
        if alert.status_code != 200:
            return False
        return alert.json().get("xai_report_ref") == report_id

    wait_until(linked_from_alert, timeout=10)
    alert = client.get(f"{GATEWAY_URL}/v1/alerts/{alert_id}").json()
    assert alert["xai_report_url"] == f"/v1/xai/{report_id}"
    response = client.get(f"{GATEWAY_URL}{alert['xai_report_url']}")
    assert response.status_code == 200, (
        "Gateway cannot serve the linked XAI report: GET /v1/xai/{reportId} returned "
        f"{response.status_code}"
    )
    assert response.json()["payload"]["reportId"] == report_id


def test_gateway_serves_only_stix21_valid_bundles(client: httpx.Client) -> None:
    response = client.get(f"{GATEWAY_URL}/v1/alerts")
    assert response.status_code == 200, (
        "Gateway GET /v1/alerts cannot pass real Event Store records through its documented "
        f"response model (HTTP {response.status_code})"
    )
    body = response.json()
    assert body["items"], "Gateway returned no alert bundles"
    invalid: list[str] = []
    for item in body["items"]:
        bundle = item["bundle"]
        result = validate_instance(bundle, ValidationOptions(version="2.1"))
        if not result.is_valid:
            invalid.append(f"{item.get('stix_id') or bundle.get('id')}: {result.errors}")
        attack = next(obj for obj in bundle["objects"] if obj.get("type") == "x-attack-type")
        priority = attack.get("extensions", {}).get("x-attack-type-ext", {}).get("priority")
        if priority not in {"critical", "high", "medium", "low"}:
            invalid.append(f"{item.get('stix_id') or bundle.get('id')}: invalid priority {priority!r}")
    assert not invalid, "; ".join(invalid)


def test_gateway_feedback_is_stored_per_rule_and_received_by_engine(
    client: httpx.Client, probe_alerts: list[dict]
) -> None:
    # Gateway accepts the direct AlertFeedback body (not the bus envelope), fills in
    # uc/feedbackId, wraps it, stores it and publishes it (api-gateway README.md:56-82;
    # docs/openapi-v1.yaml:266-342). X-API-Key operator authentication and the
    # anonymous-write 401 are documented at api-gateway README.md:101-105.
    alert_id = _alert_id(probe_alerts[0])
    fp_id = f"fp-int-{uuid.uuid4()}"
    fn_id = f"fn-int-{uuid.uuid4()}"
    now = datetime.now(UTC)
    now_text = now.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    rule_id = bundle_rule_id(probe_alerts[0])
    false_positive = {
        "feedbackId": fp_id,
        "type": "false_positive",
        "alertId": alert_id,
        "reason": "integration-test synthetic false positive",
        "operator": "integration-test",
        "dataClass": "public",
    }
    false_negative = {
        "feedbackId": fn_id,
        "type": "false_negative",
        "window": {
            "start": (now - timedelta(minutes=1)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "end": now_text,
        },
        "entity": {"ip": "198.18.0.1"},
        "expected": {"ruleId": rule_id},
        "evidenceRef": "integration-test synthetic false negative",
        "operator": "integration-test",
        "dataClass": "public",
    }

    anonymous = client.post(f"{GATEWAY_URL}/v1/feedback", json=false_positive)
    assert anonymous.status_code == 401, (
        "Gateway must reject an anonymous write before the read-only/feedback handling; "
        f"got HTTP {anonymous.status_code}"
    )
    responses = [
        client.post(f"{GATEWAY_URL}/v1/feedback", json=item, headers=AUTH_HEADERS)
        for item in (false_positive, false_negative)
    ]
    assert all(200 <= response.status_code < 300 for response in responses), (
        "Gateway rejected authenticated operator FP/FN feedback: HTTP "
        f"{[response.status_code for response in responses]}"
    )

    stored = client.get(f"{EVENT_STORE_URL}/v1/rules/{rule_id}/feedback", params={"uc": UC})
    assert stored.status_code == 200
    stored_ids = {item["feedbackId"] for item in stored.json()["items"]}
    assert {fp_id, fn_id} <= stored_ids

    gateway_summary = client.get(
        f"{GATEWAY_URL}/v1/rules/{rule_id}/feedback", params={"uc": UC}, headers=AUTH_HEADERS
    )
    assert gateway_summary.status_code == 200, gateway_summary.text
    gateway_ids = {item["feedbackId"] for item in gateway_summary.json()["items"]}
    assert {fp_id, fn_id} <= gateway_ids

    forwarded = kafka_messages(FEEDBACK_TOPIC, timeout=5)
    forwarded_ids = {item.get("payload", {}).get("feedbackId") for item in forwarded}
    assert {fp_id, fn_id} <= forwarded_ids, (
        "feedback was stored but no AlertFeedbackSubmitted envelope reached secanod.int.feedback "
        "for the Engine"
    )


def test_external_llm_path_is_disabled_unless_anonymised() -> None:
    # The integration deployment must not enable an external endpoint. The components'
    # documented boundary is explicit opt-in plus public/anonymised data (secAnoD-06);
    # full anonymisation in XAI is XA-2.7.
    def env_of(container: str) -> dict[str, str]:
        result = subprocess.run(
            ["docker", "inspect", container, "--format", "{{json .Config.Env}}"],
            check=True,
            capture_output=True,
            text=True,
        )
        values: dict[str, str] = {}
        for item in json_loads_list(result.stdout):
            key, _, value = item.partition("=")
            values[key] = value
        return values

    engine = env_of("secanod-int-llm-engine")
    xai = env_of("secanod-int-xai")
    assert engine.get("ALLOW_EXTERNAL_LLM", "false").lower() != "true"
    assert xai.get("XAI_ALLOW_EXTERNAL_LLM", "false").lower() != "true"
    assert xai.get("XAI_MODE", "template") == "template"


def json_loads_list(text: str) -> list[str]:
    value = json.loads(text)
    return value if isinstance(value, list) else []
