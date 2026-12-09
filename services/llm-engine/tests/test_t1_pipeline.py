import math
from datetime import UTC, datetime, timedelta
from typing import Any

import numpy as np
import pytest

import secanod_llm_engine.pipeline as pipeline_module
from secanod_llm_engine.benchmark import Counts, binary_counts, rule230_window_predictions
from secanod_llm_engine.config import EngineConfig
from secanod_llm_engine.contracts import validate_message
from secanod_llm_engine.detection.llm import LLMError, MockReasoningClient
from secanod_llm_engine.detection.t1 import (
    T1IsolationForestDetector,
    _numeric_features,
    feature_names,
)
from secanod_llm_engine.ingest.flows import load_ocpp_app_csv
from secanod_llm_engine.ingest.mmt import parse_mmt_jsonl
from secanod_llm_engine.models import EventWindow, LLMAssessment, NormalizedEvent, T1Indicator
from secanod_llm_engine.pipeline import run_pipeline, run_pipeline_incremental, serialize_window
from secanod_llm_engine.scope import ScopePolicy

START = datetime(2026, 1, 1, tzinfo=UTC)


def event(event_id, signal="network_flow", seconds=0, label=None, **attributes):
    return NormalizedEvent(
        event_id=event_id,
        uc="UC5",
        timestamp=START + timedelta(seconds=seconds),
        entity_ip="10.0.0.1",
        signal_type=signal,
        source_type="test",
        attributes=attributes,
        label=label,
    )


def window(*events):
    return EventWindow(
        uc="UC5",
        entity_ip="10.0.0.1",
        start=START,
        end=START + timedelta(seconds=10),
        events=tuple(events),
    )


def test_numeric_features_skip_ports_bools_text_and_non_finite_values():
    item = event(
        "e",
        x=1,
        y=2.5,
        src_port=80,
        flag=True,
        name="a",
        bad=math.inf,
        nan=math.nan,
        unrepresentable=10**10000,
    )
    assert _numeric_features(item) == {"x": 1.0, "y": 2.5}
    assert feature_names(
        [item, event("o", signal="application_behavior", z=1)], "network_flow"
    ) == [
        "x",
        "y",
    ]


def test_training_skips_rule_alerts_attack_only_and_featureless_signals():
    events = [event(f"n{i}", x=float(i % 3)) for i in range(20)]
    events += [event("attack", signal="application_behavior", label="attack", z=9.0)]
    events += [event("text", signal="system_metric", name="cpu")]
    detector = T1IsolationForestDetector.train(
        events, ["rule_alert", "network_flow", "application_behavior", "system_metric"]
    )
    assert list(detector.models) == ["network_flow"]
    assert detector.models["network_flow"].features == ["x"]


def test_model_round_trip_and_format_check(tmp_path):
    detector = T1IsolationForestDetector.train(
        [event(f"n{i}", x=float(i)) for i in range(10)], ["network_flow"]
    )
    path = tmp_path / "t1.joblib"
    detector.save(path)
    assert list(T1IsolationForestDetector.load(path).models) == ["network_flow"]

    import joblib

    joblib.dump({"format": "other", "models": {}}, path)
    with pytest.raises(ValueError, match="unsupported T1 model format 'other'"):
        T1IsolationForestDetector.load(path)


def trained_detector():
    values = np.random.default_rng(0).normal(10.0, 1.0, 300)
    normal = [event(f"n{i}", x=float(value)) for i, value in enumerate(values)]
    return T1IsolationForestDetector.train(normal, ["network_flow"])


def test_inspect_window_reports_rule_alerts_and_anomalies_with_stable_tie_break():
    detector = trained_detector()
    flagged, score = detector.models["network_flow"].score_event(event("odd", x=1000.0))
    assert bool(flagged) is True
    assert 0.5 < score <= 1.0
    indicators = detector.inspect_window(
        window(
            event("alert", signal="rule_alert", rule_id=40),
            event("odd-a", x=1000.0),
            event("odd-b", x=1000.0),
            event("nomodel", signal="application_behavior", z=1.0),
        )
    )
    by_signal = {item.signal: item for item in indicators}
    assert set(by_signal) == {"rule_alert", "network_flow"}
    assert by_signal["rule_alert"].score == 1.0
    assert by_signal["rule_alert"].detector == "mmt-security"
    assert by_signal["network_flow"].source_event_id == "odd-b"
    assert by_signal["network_flow"].score == score


def test_inspect_window_has_no_indicator_for_typical_values():
    assert trained_detector().inspect_window(window(event("usual", x=10.0))) == []


class FixedDetector:
    def __init__(self, indicators):
        self.indicators = indicators

    def inspect_window(self, _window):
        return self.indicators


class SignalEchoDetector:
    def inspect_window(self, window):
        return [
            T1Indicator(
                signal=item.signal_type,
                score=0.8,
                source_event_id=item.event_id,
                detector="test",
            )
            for item in window.events
        ]


def indicator(signal, score, source):
    return T1Indicator(signal=signal, score=score, source_event_id=source, detector="t")


def write_scope_profile(path, threat_class):
    path.write_text(
        "uc: UC5\n"
        "signals:\n"
        "  network_flow:\n"
        "    detector: isolation_forest\n"
        "  application_behavior:\n"
        "    detector: isolation_forest\n"
        "scope:\n"
        f"  threat_classes: [{threat_class}]\n",
        encoding="utf-8",
    )
    return path


def test_pipeline_gates_single_signal_windows_out():
    events = [event("a", x=1.0)]
    result = run_pipeline(
        events,
        EngineConfig(),
        FixedDetector([indicator("network_flow", 0.9, "a")]),
        MockReasoningClient(),
    )
    assert result.t1_positive_windows == 1
    assert result.gated_windows == 0
    assert result.detections == []


def test_pipeline_emits_schema_valid_detection_with_rule_alerts():
    events = [
        event("a", x=1.0),
        event("b", signal="application_behavior", flow_total_ocpp16_heartbeat_packets=40),
        event("r2", signal="rule_alert", rule_id=231),
        event("r1", signal="rule_alert", rule_id=230),
    ]
    detector = FixedDetector(
        [indicator("network_flow", 0.6, "a"), indicator("application_behavior", 0.8, "b")]
    )
    result = run_pipeline(events, EngineConfig(instance="t"), detector, MockReasoningClient())
    (detection,) = result.detections
    validate_message(detection, "o5-anomaly-classified.schema.json")
    payload = detection["payload"]
    assert detection["eventSource"] == "secanod.llm-engine.t"
    assert payload["relatedRuleAlerts"] == ["230", "231"]
    assert payload["label"] == "cyberattack_ocpp16_dos_flooding_heartbeat"
    assert payload["confidence"] == 0.8
    assert payload["detectionId"].startswith("det-")
    assert len(result.llm_latencies_ms) == 1


def test_pipeline_input_scope_filters_uc_signal_and_protocol():
    config = EngineConfig(
        uc="UC5",
        signal_detectors=(
            ("network_flow", "isolation_forest"),
            ("application_behavior", "isolation_forest"),
        ),
        scope_protocols=("OCPP_EXAMPLE",),
    )
    events = [
        event("in-network", protocol="OCPP_EXAMPLE"),
        event("in-application", signal="application_behavior", protocol="OCPP_EXAMPLE"),
        event("wrong-uc", protocol="OCPP_EXAMPLE").model_copy(update={"uc": "UC2"}),
        event("wrong-signal", signal="sensor_data", protocol="OCPP_EXAMPLE"),
        event("wrong-protocol", signal="application_behavior", protocol="MODBUS"),
        event("unknown-protocol", signal="application_behavior"),
    ]
    result = run_pipeline(events, config, SignalEchoDetector(), MockReasoningClient())
    scoped_ids = {item.event_id for window in result.windows for item in window.events}
    assert scoped_ids == {"in-network", "in-application"}


def test_mmt_ocpp_fixture_flow_is_second_in_scope_signal_alongside_rule_alert():
    events = parse_mmt_jsonl("tests/fixtures/mmt/mmt-ocpp-heartbeat-alert-sample.jsonl")
    config = EngineConfig(scope_protocols=("OCPP_EXAMPLE",))
    result = run_pipeline(events, config, SignalEchoDetector(), MockReasoningClient())
    scoped_signals = {item.signal_type for window in result.windows for item in window.events}
    assert {"network_flow", "rule_alert"} <= scoped_signals
    (detection,) = result.detections
    validate_message(detection, "o5-anomaly-classified.schema.json")
    assert detection["payload"]["relatedRuleAlerts"] == ["230"]
    assert {item["signal"] for item in detection["payload"]["indicators"]} == {
        "network_flow",
        "rule_alert",
    }


def test_mmt_ocpp_fixture_is_out_of_scope_for_another_protocol_boundary():
    events = parse_mmt_jsonl("tests/fixtures/mmt/mmt-ocpp-heartbeat-alert-sample.jsonl")
    config = EngineConfig(scope_protocols=("MODBUS",))
    result = run_pipeline(events, config, SignalEchoDetector(), MockReasoningClient())
    assert result.windows == []
    assert result.detections == []


def test_threat_scope_matches_documented_live_heartbeat_label():
    scope = ScopePolicy(EngineConfig(scope_threat_classes=("dos_flooding_heartbeat",)))
    assert scope.threat_matches("cyberattack_ocpp16_dos_flooding_heartbeat") is True
    assert scope.threat_matches("OCPP_Heartbeat_Flooding") is True
    assert scope.threat_matches("cyberattack_ocpp16_fdi_chargingprofile") is False


def test_threat_scope_matches_identical_custom_class():
    scope = ScopePolicy(EngineConfig(scope_threat_classes=("custom_attack",)))
    assert scope.threat_matches("custom_attack") is True
    assert scope.threat_matches("Custom Attack") is True
    assert scope.threat_matches("other_attack") is False


def test_overlapping_custom_classes_prefer_exact_and_reject_qualified_wording():
    from secanod_llm_engine.labels import canonicalize_label

    configured = ("custom_attack", "custom_attack_variant")
    scope = ScopePolicy(EngineConfig(scope_threat_classes=configured))
    assert scope.threat_matches("custom_attack_variant") is True
    assert canonicalize_label("custom_attack_variant", scope.threat_classes).canonical == (
        "custom_attack_variant"
    )
    for raw in (
        "not_custom_attack",
        "benign custom attack",
        "x_custom_attack_variant",
    ):
        mapping = canonicalize_label(raw, scope.threat_classes)
        assert mapping.canonical == "unknown"
        assert mapping.in_taxonomy is False


def test_custom_class_containing_documented_alias_token_stays_custom():
    scope = ScopePolicy(EngineConfig(scope_threat_classes=("credential_stuffing",)))
    assert scope.threat_classes == ("credential_stuffing",)
    assert scope.threat_matches("credential_stuffing") is True
    assert scope.threat_matches("cyberattack_ocpp16_doc_idtag") is False


def test_cross_taxonomy_ambiguous_wording_fails_closed():
    from secanod_llm_engine.labels import canonicalize_label

    configured = ("dos_flooding_heartbeat", "custom_attack")
    mapping = canonicalize_label("heartbeat_flooding custom_attack", configured)
    assert mapping.canonical == "unknown"
    assert mapping.in_taxonomy is False


class FixedReasoning:
    """Reasoning double returning one fixed label (#34 wording tests)."""

    name = "fixed-llm"
    version = "test"

    def __init__(self, label, mitre=("T1498",)):
        self.label = label
        self.mitre = list(mitre)

    def assess(self, _serialized: dict[str, Any]) -> tuple[LLMAssessment, float]:
        return LLMAssessment(label=self.label, mitre=self.mitre, confidence=0.9), 1.0


def test_custom_scope_threat_class_matches_input_and_assessment(tmp_path):
    """Configured custom classes remain usable without a code change."""
    profile = write_scope_profile(tmp_path / "custom-scope.yaml", "custom_attack")
    events = [
        event("network", threat_class="custom_attack"),
        event("application", signal="application_behavior", threat_class="custom_attack"),
    ]
    result = run_pipeline(
        events,
        EngineConfig.from_file(profile),
        SignalEchoDetector(),
        FixedReasoning("custom_attack"),
    )
    (detection,) = result.detections
    assert detection["payload"]["label"] == "custom_attack"
    assert result.out_of_taxonomy_labels == []


@pytest.mark.parametrize(
    "paraphrase",
    [
        "heartbeat_flooding",
        "anomalous_ocpp_heartbeat_flood",
        "Heartbeat Flooding DoS",
        "dos_flooding_heartbeat",
        "cyberattack_ocpp16_dos_flooding_heartbeat",
    ],
)
def test_uc5_scoped_run_keeps_detection_for_equivalent_label_wording(tmp_path, paraphrase):
    """#34 AC2: a UC5-scoped run must not lose a correct detection over wording."""
    profile = write_scope_profile(tmp_path / "scope.yaml", "dos_flooding_heartbeat")
    events = [
        event("network", protocol="OCPP_EXAMPLE"),
        event(
            "application",
            signal="application_behavior",
            protocol="OCPP_EXAMPLE",
            flow_total_ocpp16_heartbeat_packets=40,
        ),
    ]
    result = run_pipeline(
        events,
        EngineConfig.from_file(profile),
        SignalEchoDetector(),
        FixedReasoning(paraphrase),
    )
    assert len(result.detections) == 1
    assert result.detections[0]["payload"]["label"] == ("cyberattack_ocpp16_dos_flooding_heartbeat")
    assert result.out_of_taxonomy_labels == []


def test_out_of_taxonomy_label_is_flagged_and_canonical_not_silently_dropped():
    """#34 AC3: an unmatchable label is recorded, never silently dropped."""
    events = [
        event("network", protocol="OCPP_EXAMPLE"),
        event(
            "application",
            signal="application_behavior",
            protocol="OCPP_EXAMPLE",
            flow_total_ocpp16_heartbeat_packets=40,
        ),
    ]
    result = run_pipeline(
        events,
        EngineConfig(),
        SignalEchoDetector(),
        FixedReasoning("weird telemetry noise"),
    )
    # Flagged as out-of-taxonomy with the raw wording preserved.
    assert result.out_of_taxonomy_labels == [
        {"window": result.windows[0].key, "label": "weird telemetry noise"}
    ]
    # Canonical ``unknown`` label in the detection: still emitted under the
    # default (unscoped) configuration instead of vanishing.
    (detection,) = result.detections
    assert detection["payload"]["label"] == "unknown"
    assert detection["payload"]["mitre"] == ["T1498"]


def test_out_of_taxonomy_label_keeps_detection_in_uc5_scope():
    """#34 AC2/AC3: wording outside the scope projection is flagged, not dropped."""
    config = EngineConfig(scope_threat_classes=("dos_flooding_heartbeat",))
    events = [
        event("network", protocol="OCPP_EXAMPLE"),
        event(
            "application",
            signal="application_behavior",
            protocol="OCPP_EXAMPLE",
            flow_total_ocpp16_heartbeat_packets=40,
        ),
    ]
    result = run_pipeline(events, config, SignalEchoDetector(), FixedReasoning("flood of traffic"))
    assert result.out_of_taxonomy_labels == [
        {"window": result.windows[0].key, "label": "flood of traffic"}
    ]
    # ``unknown`` matches no configured threat class: legitimately out of the
    # scope projection, but explicitly recorded above.
    assert result.detections == []


def test_benign_label_is_not_flagged_as_out_of_taxonomy():
    """#34: explicit benign wording is in the taxonomy vocabulary."""
    events = [
        event("network", protocol="OCPP_EXAMPLE"),
        event(
            "application",
            signal="application_behavior",
            protocol="OCPP_EXAMPLE",
            flow_total_ocpp16_heartbeat_packets=40,
        ),
    ]
    result = run_pipeline(events, EngineConfig(), SignalEchoDetector(), FixedReasoning("Normal"))
    assert result.out_of_taxonomy_labels == []
    assert result.detections == []


def test_unknown_label_is_not_flagged_as_out_of_taxonomy():
    """#34: 'unknown' is a valid prompt-vocabulary answer, not a taxonomy miss."""
    events = [
        event("network", protocol="OCPP_EXAMPLE"),
        event(
            "application",
            signal="application_behavior",
            protocol="OCPP_EXAMPLE",
            flow_total_ocpp16_heartbeat_packets=40,
        ),
    ]
    result = run_pipeline(events, EngineConfig(), SignalEchoDetector(), FixedReasoning("unknown"))
    assert result.out_of_taxonomy_labels == []
    (detection,) = result.detections
    assert detection["payload"]["label"] == "unknown"


@pytest.mark.parametrize(
    ("raw", "canonical", "in_taxonomy"),
    [
        (
            "cyberattack_ocpp16_dos_flooding_heartbeat",
            "cyberattack_ocpp16_dos_flooding_heartbeat",
            True,
        ),
        ("OCPP_Heartbeat_Flooding", "cyberattack_ocpp16_dos_flooding_heartbeat", True),
        ("heartbeat_flooding", "cyberattack_ocpp16_dos_flooding_heartbeat", True),
        ("anomalous_ocpp_heartbeat_flood", "cyberattack_ocpp16_dos_flooding_heartbeat", True),
        ("SetChargingProfile manipulation", "cyberattack_ocpp16_fdi_chargingprofile", True),
        ("credentials misuse", "cyberattack_ocpp16_doc_idtag", True),
        ("unauthorized access attempt", "cyberattack_ocpp16_unauthorized_access", True),
        ("normal", "benign", False),
        ("benign", "benign", False),
        ("unknown", "unknown", False),
        ("suspicious", "unknown", False),
        ("not_a_heartbeat_flood", "unknown", False),
        ("benign heartbeat flooding", "unknown", False),
        ("heartbeat flooding or unauthorized access", "unknown", False),
        ("", "unknown", False),
    ],
)
def test_canonicalize_label_maps_documented_wording(raw, canonical, in_taxonomy):
    from secanod_llm_engine.labels import canonicalize_label

    mapping = canonicalize_label(raw)
    assert mapping.canonical == canonical
    assert mapping.in_taxonomy is in_taxonomy


def test_threat_boundary_changes_detection_by_configuration_only(tmp_path):
    in_scope_profile = write_scope_profile(tmp_path / "in-scope.yaml", "dos_flooding_heartbeat")
    out_scope_profile = write_scope_profile(tmp_path / "out-scope.yaml", "fdi_chargingprofile")
    events = [
        event("network", x=1.0),
        event(
            "application",
            signal="application_behavior",
            flow_total_ocpp16_heartbeat_packets=40,
        ),
    ]
    detector = SignalEchoDetector()
    in_scope = run_pipeline(
        events,
        EngineConfig.from_file(in_scope_profile),
        detector,
        MockReasoningClient(),
    )
    out_scope = run_pipeline(
        events,
        EngineConfig.from_file(out_scope_profile),
        detector,
        MockReasoningClient(),
    )
    assert len(in_scope.detections) == 1
    assert in_scope.detections[0]["payload"]["label"] == (
        "cyberattack_ocpp16_dos_flooding_heartbeat"
    )
    assert in_scope.emitted_window_keys == {in_scope.windows[0].key}
    assert out_scope.gated_windows == 1
    assert out_scope.detections == []
    assert out_scope.emitted_window_keys == set()


def test_serialize_window_sums_numeric_features_and_omits_labels():
    serialized = serialize_window(
        window(
            event("a", label="attack", x=1, name="n", unrepresentable=10**10000), event("b", x=2.5)
        ),
        [],
    )
    assert serialized["feature_summary"] == {"x": 3.5}
    assert serialized["signal_counts"] == {"network_flow": 2}
    assert serialized["window"] == {"start": "2026-01-01T00:00:00Z", "end": "2026-01-01T00:00:10Z"}
    assert "attack" not in str(serialized)


def test_counts_handle_empty_denominators():
    assert Counts().as_dict() == {
        "tp": 0,
        "fp": 0,
        "tn": 0,
        "fn": 0,
        "precision": 0.0,
        "recall": 0.0,
        "f1": 0.0,
    }
    metrics = Counts(tp=1, fp=1, tn=0, fn=1).as_dict()
    assert metrics["precision"] == metrics["recall"] == metrics["f1"] == 0.5


def test_binary_counts_cover_all_four_outcomes():
    actual = {"tp": True, "fn": True, "fp": False, "tn": False}
    assert binary_counts(actual, {"tp", "fp"}) == Counts(tp=1, fp=1, tn=1, fn=1)


def test_rule230_prediction_uses_heartbeat_threshold_on_application_events():
    events = [
        event("hot", signal="application_behavior", flow_total_ocpp16_heartbeat_packets=11),
        event("edge", signal="application_behavior", flow_total_ocpp16_heartbeat_packets=10),
        event("flow", flow_total_ocpp16_heartbeat_packets=99),
    ]
    keys = {"hot": "w1", "edge": "w2", "flow": "w3"}
    assert rule230_window_predictions(events, keys) == {"w1"}


def chunked(events, size):
    return [events[index : index + size] for index in range(0, len(events), size)]


def two_signal_events(count):
    return [
        item
        for index in range(count)
        for item in (
            event(f"n{index}", seconds=index, x=1.0),
            event(
                f"a{index}",
                signal="application_behavior",
                seconds=index,
                flow_total_ocpp16_heartbeat_packets=40,
            ),
        )
    ]


def test_incremental_pipeline_matches_batch_output_for_ordered_events():
    events = two_signal_events(25)
    detector = SignalEchoDetector()
    config = EngineConfig(instance="t")
    batch = run_pipeline(events, config, detector, MockReasoningClient())
    incremental = run_pipeline_incremental(
        chunked(events, 4), config, detector, MockReasoningClient()
    )

    assert incremental.detections == batch.detections
    assert [item.key for item in incremental.windows] == [item.key for item in batch.windows]
    assert incremental.window_count == len(batch.windows)
    assert incremental.detection_count == len(batch.detections)


def test_incremental_pipeline_matches_batch_output_for_out_of_order_events():
    events = list(reversed(two_signal_events(25)))
    config = EngineConfig(instance="t", window_seconds=10, window_step_seconds=5)
    batch = run_pipeline(events, config, SignalEchoDetector(), MockReasoningClient())
    incremental = run_pipeline_incremental(
        chunked(events, 4), config, SignalEchoDetector(), MockReasoningClient()
    )

    assert incremental.detections == batch.detections
    assert [item.key for item in incremental.windows] == [item.key for item in batch.windows]
    assert incremental.window_count == len(batch.windows)
    assert incremental.detection_count == len(batch.detections)


def test_incremental_pipeline_matches_batch_for_time_ordered_public_ocpp_events():
    path = "data/golden/v0/ocpp16-app-layer-combined-test.csv.gz"
    events = load_ocpp_app_csv(path)
    assert any(
        later.timestamp < earlier.timestamp
        for earlier, later in zip(events, events[1:], strict=False)
    )
    config = EngineConfig(instance="t")
    batch = run_pipeline(events, config, SignalEchoDetector(), MockReasoningClient())
    ordered = sorted(events, key=lambda event: event.timestamp)
    incremental = run_pipeline_incremental(
        chunked(ordered, 200),
        config,
        SignalEchoDetector(),
        MockReasoningClient(),
    )

    assert incremental.detections == batch.detections
    assert [item.key for item in incremental.windows] == [item.key for item in batch.windows]
    assert incremental.window_count == len(batch.windows)
    assert incremental.detection_count == len(batch.detections)


def test_incremental_pipeline_matches_batch_for_overlapping_windows():
    events = two_signal_events(25)
    config = EngineConfig(instance="t", window_seconds=10, window_step_seconds=5)
    batch = run_pipeline(events, config, SignalEchoDetector(), MockReasoningClient())
    incremental = run_pipeline_incremental(
        chunked(events, 4), config, SignalEchoDetector(), MockReasoningClient()
    )

    assert incremental.detections == batch.detections
    assert len(incremental.windows) == len(batch.windows)


def test_incremental_pipeline_retention_is_bounded_by_open_window_horizon(monkeypatch):
    original = pipeline_module.windows_for_events
    input_sizes = []

    def counting_windows_for_events(items, window_seconds, step_seconds):
        input_sizes.append(len(items))
        return original(items, window_seconds, step_seconds)

    def maximum_retained(event_count):
        input_sizes.clear()
        run_pipeline_incremental(
            chunked(two_signal_events(event_count), 4),
            EngineConfig(),
            SignalEchoDetector(),
            MockReasoningClient(),
        )
        return max(input_sizes)

    monkeypatch.setattr(pipeline_module, "windows_for_events", counting_windows_for_events)

    assert maximum_retained(100) == maximum_retained(200)


def test_incremental_pipeline_streams_detections_without_retaining_payloads():
    events = two_signal_events(12)
    streamed = []
    result = run_pipeline_incremental(
        chunked(events, 4),
        EngineConfig(instance="t"),
        SignalEchoDetector(),
        MockReasoningClient(),
        on_detection=streamed.append,
    )

    assert streamed
    assert result.detection_count == len(streamed)
    assert result.detections == []
    assert result.windows == []
    assert result.window_count == 2


def test_incremental_pipeline_emits_before_input_is_exhausted():
    events = two_signal_events(50)
    first_chunk_size = 82
    streamed = []

    def chunks():
        yield events[:first_chunk_size]
        assert streamed, "no detection was emitted before the remaining input was requested"
        yield events[first_chunk_size:]

    result = run_pipeline_incremental(
        chunks(),
        EngineConfig(instance="t"),
        SignalEchoDetector(),
        MockReasoningClient(),
        on_detection=streamed.append,
    )

    assert streamed
    assert result.detection_count == len(streamed)


def test_incremental_pipeline_late_rows_cannot_reopen_emitted_windows():
    # 10 s windows with a 30 s lateness horizon. When the last chunk arrives the
    # [0, 10) window is more than lateness plus one window behind the watermark.
    config = EngineConfig(instance="t", window_seconds=10, window_step_seconds=10)

    def pair(name, seconds):
        return [
            event(f"n-{name}", seconds=seconds, x=1.0),
            event(
                f"a-{name}",
                signal="application_behavior",
                seconds=seconds,
                flow_total_ocpp16_heartbeat_packets=40,
            ),
        ]

    chunks = [
        pair("early", 1),
        pair("mid", 50),
        pair("newest", 100),
        pair("too-late", 2) + pair("late-but-open", 75),
    ]

    result = run_pipeline_incremental(chunks, config, SignalEchoDetector(), MockReasoningClient())

    detection_ids = [item["payload"]["detectionId"] for item in result.detections]
    event_ids = [item["eventId"] for item in result.detections]
    assert detection_ids
    assert len(set(detection_ids)) == len(detection_ids)
    assert len(set(event_ids)) == len(event_ids)
    assert [(item.start - START).seconds for item in result.windows] == [0, 50, 70, 100]
    window_events = {
        item.start - START: {e.event_id for e in item.events} for item in result.windows
    }
    assert window_events[timedelta(0)] == {"n-early", "a-early"}
    assert window_events[timedelta(seconds=70)] == {"n-late-but-open", "a-late-but-open"}
    assert result.window_count == 4


class FailingReasoningClient:
    """Reasoning double that raises ``LLMError`` on the ``fail_index``-th call."""

    name = "flaky-llm"
    version = "test"

    def __init__(self, fail_index: int):
        self.fail_index = fail_index
        self.calls = 0

    def assess(self, serialized_window):
        self.calls += 1
        if self.calls == self.fail_index:
            raise LLMError("LLM endpoint call failed: timed out")
        return MockReasoningClient().assess(serialized_window)


def three_gated_windows():
    """Three windows, each with two events on independent signals (the
    correlation gate needs at least two agreeing indicators)."""
    return [
        event("w0-net", x=1000.0, seconds=0),
        event("w0-app", signal="application_behavior", x=1000.0, seconds=1),
        event("w1-net", x=1000.0, seconds=120),
        event("w1-app", signal="application_behavior", x=1000.0, seconds=121),
        event("w2-net", x=1000.0, seconds=240),
        event("w2-app", signal="application_behavior", x=1000.0, seconds=241),
    ]


def test_single_llm_error_does_not_discard_prior_detections():
    # Regression for #35 (G12-11): one failing T2 call used to abort the run
    # and discard every already-assessed window.
    reasoning = FailingReasoningClient(fail_index=2)
    result = run_pipeline(
        three_gated_windows(),
        EngineConfig(),
        SignalEchoDetector(),
        reasoning,
    )
    assert reasoning.calls == 3
    assert len(result.detections) == 2
    assert result.complete is False
    assert len(result.failed_windows) == 1
    assert result.failed_windows[0]["error"] == "LLM endpoint call failed: timed out"
    failed_key = result.failed_windows[0]["window"]
    assert failed_key not in result.emitted_window_keys


def test_fail_fast_keeps_abort_on_first_llm_error():
    reasoning = FailingReasoningClient(fail_index=2)
    with pytest.raises(LLMError, match="timed out"):
        run_pipeline(
            three_gated_windows(),
            EngineConfig(),
            SignalEchoDetector(),
            reasoning,
            fail_fast=True,
        )
    assert reasoning.calls == 2


def test_pipeline_result_is_complete_when_no_window_fails():
    result = run_pipeline(
        three_gated_windows(),
        EngineConfig(),
        SignalEchoDetector(),
        MockReasoningClient(),
    )
    assert result.failed_windows == []
    assert result.complete is True
