import copy
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, unquote, urlparse

import httpx
import pytest

from secanod_llm_engine.baselines import (
    BASELINE_DETECTOR,
    EventStoreBaselineClient,
    EventStoreBaselineDetector,
    EventStoreBaselineError,
)
from secanod_llm_engine.config import DEFAULT_BASELINE_TRAINING_PERIOD_SECONDS, EngineConfig
from secanod_llm_engine.models import EventWindow, NormalizedEvent
from secanod_llm_engine.streaming import (
    CompositeWindowDetector,
    MMTEvidenceDetector,
    build_streaming_detector,
)
from secanod_llm_engine.timeutil import format_z

ENTITY = "10.0.0.10"
SIGNAL = "network_flow"
BASE = datetime(2026, 1, 1, tzinfo=UTC)


class BaselineAPIHarness:
    """In-memory implementation of the documented baseline wire contract."""

    def __init__(self):
        self.rows = {}
        self.requests = []

    @staticmethod
    def _parts(url):
        parts = [unquote(part) for part in urlparse(str(url)).path.split("/") if part]
        return parts[2], parts[3]

    def latest(self, entity=ENTITY, signal=SIGNAL, uc="UC5"):
        rows = self.rows.get((entity, signal, uc), [])
        return copy.deepcopy(rows[-1]) if rows else None

    def restore(self, rows):
        self.rows = copy.deepcopy(rows)

    def snapshot(self):
        return copy.deepcopy(self.rows)

    def handler(self, request):
        self.requests.append((request.method, request.url.path))
        entity, signal = self._parts(request.url)
        query = parse_qs(urlparse(str(request.url)).query)
        if request.method == "GET":
            uc = query.get("uc", ["UC5"])[0]
            rows = self.rows.get((entity, signal, uc), [])
            if "version" in query:
                rows = [row for row in rows if row["version"] == int(query["version"][0])]
            if "status" in query:
                rows = [row for row in rows if row["status"] == query["status"][0]]
            if not rows:
                return httpx.Response(404, json={"detail": "baseline not found"})
            return httpx.Response(200, json=copy.deepcopy(rows[-1]))
        if request.method == "PUT":
            body = json.loads(request.content.decode())
            lifecycle = body.get("parameters", {}).get("lifecycle", {})
            period = lifecycle.get("initialTrainingPeriodSeconds")
            if body.get("status") not in {"training", "active", "retired"}:
                return httpx.Response(422, json={"detail": "invalid status"})
            if not isinstance(period, int | float) or period <= 0:
                return httpx.Response(422, json={"detail": "invalid training period"})
            if not body.get("versionTime") or not isinstance(body.get("parameters"), dict):
                return httpx.Response(422, json={"detail": "missing baseline fields"})
            uc = body.get("uc") or "UC5"
            key = (entity, signal, uc)
            rows = self.rows.setdefault(key, [])
            version = len(rows) + 1
            rare_events = body.get("rareEvents")
            if rare_events is None:
                rare_events = copy.deepcopy(rows[-1].get("rareEvents", [])) if rows else []
            row = {
                "entity": entity,
                "signal": signal,
                "uc": uc,
                "dataClass": body.get("dataClass") or "public",
                "version": version,
                "status": body["status"],
                "versionTime": body["versionTime"],
                "parameters": copy.deepcopy(body["parameters"]),
                "rareEvents": copy.deepcopy(rare_events),
            }
            rows.append(row)
            return httpx.Response(
                200,
                json={
                    "entity": entity,
                    "signal": signal,
                    "version": version,
                    "status": row["status"],
                    "written": 1,
                },
            )
        return httpx.Response(405, json={"detail": "method not allowed"})

    def client(self):
        return httpx.Client(
            base_url="http://event-store.test",
            transport=httpx.MockTransport(self.handler),
        )


def make_client(harness):
    return EventStoreBaselineClient("http://event-store.test", client=harness.client())


def flow_event(
    day,
    packet_count,
    label=None,
    event_id=None,
    entity=ENTITY,
    seconds=0,
    source_type="mmt_session",
):
    timestamp = BASE + timedelta(days=day, minutes=5, seconds=seconds)
    return NormalizedEvent(
        event_id=event_id or f"e-{day}-{packet_count}-{label or 'normal'}",
        uc="UC5",
        timestamp=timestamp,
        entity_ip=entity,
        signal_type=SIGNAL,
        source_type=source_type,
        attributes={"packet_count": float(packet_count)},
        label=label,
    )


def one_event_window(event):
    return EventWindow(
        uc=event.uc,
        entity_ip=event.entity_ip,
        start=event.timestamp - timedelta(minutes=5),
        end=event.timestamp + timedelta(minutes=5),
        events=(event,),
    )


def inspect_events(detector, events):
    return [detector.inspect_window(one_event_window(event)) for event in events]


def test_client_uses_documented_paths_and_append_only_versions():
    harness = BaselineAPIHarness()
    client = make_client(harness)
    assert client.get_baseline(ENTITY, SIGNAL, "UC5") is None
    payload = {
        "uc": "UC5",
        "status": "training",
        "versionTime": format_z(BASE),
        "parameters": {
            "lifecycle": {"initialTrainingPeriodSeconds": DEFAULT_BASELINE_TRAINING_PERIOD_SECONDS}
        },
        "rareEvents": [],
    }
    first = client.put_baseline(ENTITY, SIGNAL, payload)
    second = client.put_baseline(ENTITY, SIGNAL, payload)
    assert (first["version"], second["version"]) == (1, 2)
    assert client.get_baseline(ENTITY, SIGNAL, "UC5")["version"] == 2
    assert ("/v1/baselines/10.0.0.10/network_flow", "PUT") in [
        (path, method) for method, path in harness.requests
    ]
    client.close()


def test_client_surfaces_non_success_responses():
    def failing(_request):
        return httpx.Response(500, json={"detail": "backend unavailable"})

    transport = httpx.MockTransport(failing)
    client = EventStoreBaselineClient(
        "http://event-store.test",
        client=httpx.Client(base_url="http://event-store.test", transport=transport),
    )
    with pytest.raises(EventStoreBaselineError, match="HTTP 500"):
        client.get_baseline(ENTITY, SIGNAL, "UC5")


def test_secanod04_synthetic_baseline_lifecycle_and_rare_event_retention():
    harness = BaselineAPIHarness()
    detector = EventStoreBaselineDetector(make_client(harness), EngineConfig())

    training = [flow_event(day, (98, 100, 102)[day % 3]) for day in range(14)]
    assert all(not batch for batch in inspect_events(detector, training))
    stored_after_training = harness.latest()
    assert stored_after_training["status"] == "training"
    lifecycle = stored_after_training["parameters"]["lifecycle"]
    assert lifecycle["initialTrainingPeriodSeconds"] >= 14 * 24 * 60 * 60

    normal_active = flow_event(14, 100)
    rare_first = flow_event(15, 300, label="rare_legitimate", event_id="rare-first")
    rare_repeat = flow_event(20, 300, event_id="rare-repeat")
    attack = flow_event(25, 500, event_id="attack-day-25")
    outputs = inspect_events(detector, [normal_active, rare_first, rare_repeat, attack])

    assert outputs[0] == []
    assert outputs[1] == []
    assert outputs[2] == []
    assert len(outputs[3]) == 1
    attack_indicator = outputs[3][0]
    assert attack_indicator.signal == SIGNAL
    assert attack_indicator.source_event_id == "attack-day-25"
    assert attack_indicator.detector.startswith(BASELINE_DETECTOR)

    fixed_mean = 100.0
    fixed_stddev = 2.0
    maintenance_values = [300.0, 300.0]
    fixed_maintenance_alerts = sum(
        abs(value - fixed_mean) / fixed_stddev >= 3.0 for value in maintenance_values
    )
    adaptive_maintenance_alerts = sum(len(outputs[index]) for index in (1, 2))
    assert fixed_maintenance_alerts == 2
    assert adaptive_maintenance_alerts == 0

    stored = harness.latest()
    assert stored["entity"] == ENTITY
    assert stored["signal"] == SIGNAL
    assert stored["status"] == "active"
    assert stored["version"] > 1
    assert len(stored["rareEvents"]) == 1
    rare = stored["rareEvents"][0]
    assert rare["label"] == "rare_legitimate"
    assert rare["count"] == 2
    assert rare["features"] == {"packet_count": 300.0}

    snapshot = harness.snapshot()
    probe = flow_event(26, 500, event_id="restart-probe")
    before_restart = detector.inspect_window(one_event_window(probe))
    harness.restore(snapshot)
    restarted = EventStoreBaselineDetector(make_client(harness), EngineConfig())
    after_restart = restarted.inspect_window(one_event_window(probe))
    assert [item.model_dump() for item in after_restart] == [
        item.model_dump() for item in before_restart
    ]

    closing_events = [flow_event(day, (99, 100, 101)[day % 3]) for day in (28, 29)]
    assert all(not batch for batch in inspect_events(restarted, closing_events))
    rare_after_restart = restarted.inspect_window(one_event_window(flow_event(30, 300)))
    assert rare_after_restart == []
    assert harness.latest()["rareEvents"][0]["count"] == 3


def test_detector_uses_the_configured_training_period():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    detector = EventStoreBaselineDetector(make_client(harness), config)
    training = [flow_event(0, 99), flow_event(1, 101)]
    assert all(not batch for batch in inspect_events(detector, training))
    active_probe = flow_event(2, 300, event_id="configured-period-probe")
    indicators = detector.inspect_window(one_event_window(active_probe))
    assert [item.source_event_id for item in indicators] == ["configured-period-probe"]
    lifecycle = harness.latest()["parameters"]["lifecycle"]
    assert lifecycle["initialTrainingPeriodSeconds"] == 2 * 24 * 60 * 60


def test_invalid_store_payload_is_rejected_by_wire_harness():
    harness = BaselineAPIHarness()
    client = make_client(harness)
    with pytest.raises(EventStoreBaselineError, match="HTTP 422"):
        client.put_baseline(
            ENTITY,
            SIGNAL,
            {
                "status": "training",
                "versionTime": format_z(BASE),
                "parameters": {"lifecycle": {"initialTrainingPeriodSeconds": 0}},
            },
        )


def test_configured_streaming_composes_baseline_detector():
    plain = build_streaming_detector(EngineConfig())
    assert isinstance(plain, MMTEvidenceDetector)
    configured = build_streaming_detector(EngineConfig(event_store_url="http://127.0.0.1:19120"))
    assert isinstance(configured, CompositeWindowDetector)
    assert len(configured.detectors) == 2


def test_reload_rejects_a_malformed_or_foreign_baseline_shape():
    harness = BaselineAPIHarness()
    client = make_client(harness)
    client.put_baseline(
        ENTITY,
        SIGNAL,
        {
            "uc": "UC5",
            "status": "active",
            "versionTime": format_z(BASE),
            "parameters": {
                "lifecycle": {
                    "initialTrainingPeriodSeconds": 1209600,
                    "trainingStartedAt": format_z(BASE),
                },
                "model": {"format": "other-model", "featureStats": {}},
            },
            "rareEvents": [],
        },
    )
    detector = EventStoreBaselineDetector(client, EngineConfig())
    with pytest.raises(EventStoreBaselineError, match="unsupported model format"):
        detector.inspect_window(one_event_window(flow_event(20, 100)))


def test_overlapping_window_reevaluation_does_not_learn_the_same_event_twice():
    harness = BaselineAPIHarness()
    detector = EventStoreBaselineDetector(make_client(harness), EngineConfig())
    item = flow_event(0, 100, event_id="overlap-once")
    first = one_event_window(item)
    overlapping = EventWindow(
        uc=item.uc,
        entity_ip=item.entity_ip,
        start=item.timestamp - timedelta(minutes=10),
        end=item.timestamp + timedelta(minutes=10),
        events=(item,),
    )
    detector.inspect_window(first)
    detector.inspect_window(overlapping)
    stats = harness.latest()["parameters"]["model"]["featureStats"]["packet_count"]
    assert stats["count"] == 1
    assert harness.latest()["parameters"]["model"]["seenEventIds"] == ["overlap-once"]


def test_seen_anomaly_is_rescored_when_same_window_is_reevaluated():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    detector = EventStoreBaselineDetector(make_client(harness), config)
    training = [flow_event(0, 99), flow_event(1, 101)]
    assert all(not batch for batch in inspect_events(detector, training))

    attack = flow_event(2, 300, event_id="attack-reevaluated")
    window = one_event_window(attack)
    first = detector.inspect_window(window)
    second = detector.inspect_window(window)

    assert len(first) == 1
    assert [item.model_dump() for item in second] == [item.model_dump() for item in first]
    stats = harness.latest()["parameters"]["model"]["featureStats"]["packet_count"]
    assert stats["count"] == 2


def test_restart_redelivery_rescores_anomaly_without_store_rollback():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    detector = EventStoreBaselineDetector(make_client(harness), config)
    events = [
        flow_event(0, 99, event_id="restart-train-0"),
        flow_event(1, 101, event_id="restart-train-1"),
        flow_event(2, 300, event_id="restart-attack"),
        flow_event(3, 100, event_id="restart-normal-after-attack"),
    ]
    first_outputs = inspect_events(detector, events)
    assert len(first_outputs[2]) == 1

    restarted = EventStoreBaselineDetector(make_client(harness), config)
    replay_outputs = inspect_events(restarted, events)

    assert [item.model_dump() for item in replay_outputs[2]] == [
        item.model_dump() for item in first_outputs[2]
    ]
    model = harness.latest()["parameters"]["model"]
    assert model["featureStats"]["packet_count"]["count"] == 3
    assert len(model["seenEventIds"]) == len(set(model["seenEventIds"])) == len(events)


def test_initial_training_events_do_not_alert_when_replayed_after_activation():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    detector = EventStoreBaselineDetector(make_client(harness), config)
    training = [
        flow_event(0, 99, event_id="training-replay-0"),
        flow_event(0.5, 100, event_id="training-replay-1"),
        flow_event(1, 101, event_id="training-replay-2"),
    ]
    active_normals = [
        flow_event(2 + (index + 1) / 24, 100, event_id=f"variance-shrinks-{index}")
        for index in range(18)
    ]
    attack = flow_event(3, 500, event_id="post-training-attack")
    events = training + active_normals + [attack]
    first_outputs = inspect_events(detector, events)
    assert len(first_outputs[-1]) == 1

    restarted = EventStoreBaselineDetector(make_client(harness), config)
    replay_outputs = inspect_events(restarted, events)

    assert all(not batch for batch in replay_outputs[: len(training)])
    assert [item.model_dump() for item in replay_outputs[-1]] == [
        item.model_dump() for item in first_outputs[-1]
    ]


def test_redelivered_rare_event_does_not_increment_occurrence_count():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    detector = EventStoreBaselineDetector(make_client(harness), config)
    training = [flow_event(0, 99), flow_event(1, 101)]
    assert all(not batch for batch in inspect_events(detector, training))

    rare = flow_event(2, 300, label="rare_legitimate", event_id="rare-redelivered")
    rare_window = one_event_window(rare)
    detector.inspect_window(rare_window)
    detector.inspect_window(rare_window)
    assert harness.latest()["rareEvents"][0]["count"] == 1

    repeat = flow_event(3, 300, event_id="rare-new-occurrence")
    repeat_window = one_event_window(repeat)
    detector.inspect_window(repeat_window)
    detector.inspect_window(repeat_window)
    assert harness.latest()["rareEvents"][0]["count"] == 2


def test_restart_reuses_first_near_threshold_decision_after_normal_drift():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    detector = EventStoreBaselineDetector(make_client(harness), config)
    training = [
        flow_event(0, 100, event_id="drift-train-0"),
        flow_event(1, 104, event_id="drift-train-1"),
    ]
    attack = flow_event(2, 112, event_id="near-threshold-attack")
    drift = [
        flow_event(3, 105, event_id="normal-drift-0"),
        flow_event(4, 108, event_id="normal-drift-1"),
        flow_event(5, 110, event_id="normal-drift-2"),
    ]
    events = training + [attack] + drift
    first_outputs = inspect_events(detector, events)
    attack_index = len(training)
    assert len(first_outputs[attack_index]) == 1
    assert all(not batch for batch in first_outputs[attack_index + 1 :])

    decisions = harness.latest()["parameters"]["model"]["anomalyDecisions"]
    assert [item["eventId"] for item in decisions] == ["near-threshold-attack"]
    assert decisions[0]["feature"] == "packet_count"
    assert decisions[0]["zscore"] > 3.0

    restarted = EventStoreBaselineDetector(make_client(harness), config)
    replay_outputs = inspect_events(restarted, events)
    assert [item.model_dump() for item in replay_outputs[attack_index]] == [
        item.model_dump() for item in first_outputs[attack_index]
    ]

    # The drifted baseline no longer treats the same value as anomalous, so
    # only the persisted first decision can reproduce the original indicator.
    drifted_probe = flow_event(6, 112, event_id="drifted-same-value-probe")
    assert restarted.inspect_window(one_event_window(drifted_probe)) == []


def test_record_cache_is_bounded_and_evicted_entries_reload():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    detector = EventStoreBaselineDetector(make_client(harness), config, record_cache_size=2)
    entities = ["10.0.0.20", "10.0.0.21", "10.0.0.22"]
    first_indicators = {}
    attack_windows = {}

    for index, entity in enumerate(entities):
        training = [
            flow_event(0, 99, event_id=f"cache-{index}-train-0", entity=entity),
            flow_event(1, 101, event_id=f"cache-{index}-train-1", entity=entity),
        ]
        assert all(not batch for batch in inspect_events(detector, training))
        attack = flow_event(2, 300, event_id=f"cache-{index}-attack", entity=entity)
        window = one_event_window(attack)
        indicators = detector.inspect_window(window)
        assert len(indicators) == 1
        first_indicators[entity] = [item.model_dump() for item in indicators]
        attack_windows[entity] = window

    assert len(detector._records) == 2
    assert ("UC5", entities[0], SIGNAL) not in detector._records

    for entity in entities:
        replayed = detector.inspect_window(attack_windows[entity])
        assert [item.model_dump() for item in replayed] == first_indicators[entity]
    assert len(detector._records) == 2

    for index, entity in enumerate(entities):
        model = harness.latest(entity=entity)["parameters"]["model"]
        assert model["featureStats"]["packet_count"]["count"] == 2
        assert [item["eventId"] for item in model["anomalyDecisions"]] == [f"cache-{index}-attack"]


def test_trigger_only_mmt_event_does_not_count_as_baseline_network_flow():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    baseline = EventStoreBaselineDetector(make_client(harness), config)
    training = [flow_event(0, 99), flow_event(1, 101)]
    assert all(not batch for batch in inspect_events(baseline, training))

    trigger = flow_event(2, 500, event_id="trigger-only", source_type="mmt_event")
    composite = CompositeWindowDetector([MMTEvidenceDetector(), baseline])
    indicators = composite.inspect_window(one_event_window(trigger))

    assert [(item.signal, item.detector) for item in indicators] == [
        ("network_event", "mmt-event-report")
    ]
    assert not any(item.detector.startswith(BASELINE_DETECTOR) for item in indicators)
    assert "trigger-only" not in harness.latest()["parameters"]["model"]["seenEventIds"]


def test_rare_repeat_during_training_is_suppressed_and_counted_once():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    detector = EventStoreBaselineDetector(make_client(harness), config)
    events = [
        flow_event(0, 100, event_id="rare-train-normal-0"),
        flow_event(0.25, 300, label="rare_legitimate", event_id="rare-training-first"),
        flow_event(0.5, 300, event_id="rare-training-repeat"),
        flow_event(1, 100, event_id="rare-train-normal-1"),
    ]
    assert all(not batch for batch in inspect_events(detector, events))

    stored = harness.latest()
    assert stored["rareEvents"][0]["count"] == 2
    assert stored["rareEvents"][0]["lastSeen"] == format_z(events[2].timestamp)
    stats = stored["parameters"]["model"]["featureStats"]["packet_count"]
    assert stats["count"] == 2
    assert stats["mean"] == 100.0

    detector.inspect_window(one_event_window(events[2]))
    stored_after_replay = harness.latest()
    assert stored_after_replay["rareEvents"][0]["count"] == 2
    assert stored_after_replay["parameters"]["model"]["featureStats"]["packet_count"]["count"] == 2


def test_replay_horizon_retains_high_volume_seen_ids_and_decisions():
    harness = BaselineAPIHarness()
    config = EngineConfig(baseline_training_period_seconds=2 * 24 * 60 * 60)
    detector = EventStoreBaselineDetector(make_client(harness), config)
    training = [
        flow_event(0, 99, event_id="horizon-train-0"),
        flow_event(1, 101, event_id="horizon-train-1"),
    ]
    assert all(not batch for batch in inspect_events(detector, training))

    attack = flow_event(2, 112, event_id="horizon-attack")
    normals = [
        flow_event(2, 100, event_id=f"horizon-normal-{index}", seconds=(index + 1) * 0.03)
        for index in range(1100)
    ]
    bulk_window = EventWindow(
        uc=attack.uc,
        entity_ip=attack.entity_ip,
        start=attack.timestamp - timedelta(seconds=1),
        end=attack.timestamp + timedelta(seconds=40),
        events=tuple([attack] + normals),
    )
    first = detector.inspect_window(bulk_window)
    assert len(first) == 1
    assert first[0].source_event_id == "horizon-attack"

    model = harness.latest()["parameters"]["model"]
    assert len(model["seenEventIds"]) == len(model["seenEventTimes"]) > 1024
    assert "horizon-train-0" not in model["seenEventIds"]
    assert "horizon-normal-0" in model["seenEventIds"]
    assert [item["eventId"] for item in model["anomalyDecisions"]] == ["horizon-attack"]
    assert model["featureStats"]["packet_count"]["count"] == 1102

    restarted = EventStoreBaselineDetector(make_client(harness), config)
    assert restarted.inspect_window(one_event_window(normals[0])) == []
    assert harness.latest()["parameters"]["model"]["featureStats"]["packet_count"]["count"] == 1102
    replayed = restarted.inspect_window(one_event_window(attack))
    assert [item.model_dump() for item in replayed] == [item.model_dump() for item in first]

    late = flow_event(2, 100, event_id="horizon-late", seconds=100)
    restarted.inspect_window(one_event_window(late))
    expired_model = harness.latest()["parameters"]["model"]
    assert len(expired_model["seenEventIds"]) == len(expired_model["seenEventTimes"]) == 1024
    assert "horizon-attack" not in expired_model["seenEventIds"]
    assert expired_model["anomalyDecisions"] == []
