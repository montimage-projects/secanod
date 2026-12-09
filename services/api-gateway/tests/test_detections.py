from __future__ import annotations

import json

import pytest

from secanod_api_gateway.detections import DetectionCache, DetectionContractError, parse_detection
from tests.conftest import load_fixture
from tests.detection_fixtures import detection_bytes, detection_dict, mutated_detection


def test_parse_o5_detection_envelope():
    detection = parse_detection(detection_bytes())

    assert detection.event_id == "9f3b8d8d-84b5-4bb1-a58f-4f2f4f879001"
    assert detection.event_type == "AnomalyClassified"
    assert detection.detection_id == "det-fixture-rule20"
    assert detection.uc == "UC5"
    assert detection.entity_ips == ("192.168.21.225",)
    assert detection.label == "brute-force"
    assert detection.confidence == 0.87
    assert detection.priority == "critical"
    assert load_fixture()["id"] in detection.related_rule_alerts


def test_parse_detection_preserves_unusual_label_text():
    detection = parse_detection(detection_bytes(payload={"label": "exfiltration-détection «lenta»"}))

    assert detection.label == "exfiltration-détection «lenta»"


def test_parse_o6_campaign_shape():
    raw = detection_dict()
    raw["eventType"] = "AptCampaignDetected"
    raw["payload"] = {
        "campaignId": "camp-fixture-1",
        "uc": "UC5",
        "entities": [{"ip": "192.168.21.225", "assetId": None}],
        "window": {"start": "2023-05-09T12:54:00.000Z", "end": "2023-05-09T12:54:10.000Z"},
        "label": "apt-chain",
        "confidence": 0.92,
        "priority": "high",
        "relatedDetections": ["det-fixture-rule20"],
        "model": {"name": "fixture-classifier", "version": "v1", "profile": "central"},
    }

    detection = parse_detection(json.dumps(raw).encode())

    assert detection.detection_id == "camp-fixture-1"
    assert detection.label == "apt-chain"
    assert detection.entity_ips == ("192.168.21.225",)


def test_parse_o7_prediction_shape():
    raw = detection_dict()
    raw["eventType"] = "IncidentPredicted"
    raw["payload"] = {
        "predictionId": "pred-fixture-1",
        "uc": "UC5",
        "entity": {"ip": "192.168.21.225", "assetId": None},
        "window": {"start": "2023-05-09T12:54:00.000Z", "end": "2023-05-09T12:54:10.000Z"},
        "predictedLabel": "credential-dumping",
        "confidence": 0.66,
        "priority": "medium",
        "basedOnDetections": ["det-fixture-rule20"],
        "model": {"name": "fixture-classifier", "version": "v1", "profile": "central"},
    }

    detection = parse_detection(json.dumps(raw).encode())

    assert detection.detection_id == "pred-fixture-1"
    assert detection.label == "credential-dumping"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d.pop("eventId"), "eventId"),
        (lambda d: d.update(eventType="RuleProposed"), "O5/O6/O7"),
        (lambda d: d.update(eventSource=""), "eventSource"),
        (lambda d: d.update(timestamp="2023-05-09T12:54:06"), "timezone"),
        (lambda d: d.update(specVersion="2.0"), "specVersion"),
        (lambda d: d.update(payload=[]), "payload"),
        (lambda d: d["payload"].update(entity=None, entities=None), "no entity ip"),
        (lambda d: d["payload"].update(entity={"ip": " "}), "entity.ip"),
        (lambda d: d["payload"].update(confidence=1.1), "confidence"),
        (lambda d: d["payload"].update(priority="urgent"), "priority"),
        (lambda d: d["payload"].update(priority=["critical"]), "priority"),
        (lambda d: d["payload"].update(priority={"level": "critical"}), "priority"),
        (lambda d: d["payload"].update(priority=3), "priority"),
        (lambda d: d["payload"]["window"].update(end="2023-05-09T12:53:59.000Z"), "window.start"),
        (lambda d: d["payload"].update(relatedRuleAlerts="bundle--x"), "relatedRuleAlerts"),
        (
            lambda d: d.update(timestamp="0001-01-01T00:00:00+01:00"),
            "timestamp is out of the representable UTC range",
        ),
        (
            lambda d: d.update(timestamp="9999-12-31T23:59:59-01:00"),
            "timestamp is out of the representable UTC range",
        ),
        (
            lambda d: d["payload"]["window"].update(start="0001-01-01T00:00:00+01:00"),
            "window.start is out of the representable UTC range",
        ),
        (
            lambda d: d["payload"]["window"].update(end="9999-12-31T23:59:59-01:00"),
            "window.end is out of the representable UTC range",
        ),
    ],
    ids=[
        "missing-event-id",
        "unsupported-event-type",
        "empty-event-source",
        "naive-timestamp",
        "wrong-spec-version",
        "payload-not-object",
        "no-entity",
        "blank-entity-ip",
        "confidence-out-of-range",
        "unknown-priority",
        "list-priority",
        "dict-priority",
        "numeric-priority",
        "inverted-window",
        "related-alerts-not-list",
        "overflowing-timestamp-before-epoch",
        "overflowing-timestamp-after-max",
        "overflowing-window-start",
        "overflowing-window-end",
    ],
)
def test_invalid_detection_envelope_is_rejected(mutate, message):
    with pytest.raises(DetectionContractError, match=message):
        parse_detection(mutated_detection(mutate))


@pytest.mark.parametrize(
    "raw", [b"not-json", b"\x80\x81", b"[]", None], ids=["text", "utf8", "array", "tombstone"]
)
def test_non_object_detection_input_is_rejected(raw):
    with pytest.raises(DetectionContractError):
        parse_detection(raw)


def deeply_nested_bytes(depth: int = 10000) -> bytes:
    return b"[" * depth + b"1" + b"]" * depth


def test_deeply_nested_detection_is_rejected_as_contract_error():
    # json.loads raises RecursionError for deeply nested input; it must surface as a
    # DetectionContractError so the per-message drop path in the relay can handle it.
    with pytest.raises(DetectionContractError, match="not JSON"):
        parse_detection(deeply_nested_bytes())


def test_overlong_integer_detection_is_rejected_as_contract_error():
    # json.loads raises a plain ValueError (not JSONDecodeError) when an integer literal
    # exceeds sys.get_int_max_str_digits(); it must not escape as a raw ValueError either.
    with pytest.raises(DetectionContractError, match="not JSON"):
        parse_detection(b"9" * 5000)


def surrogate_poisoned_detection(field: str) -> bytes:
    # A lone surrogate cannot be encoded to UTF-8, so it arrives as a \uXXXX escape in
    # otherwise valid JSON; json.loads restores it as an unpaired surrogate code point.
    raw = detection_bytes()
    if field == "label":
        return raw.replace(b"brute-force", b"brute-force\\ud800")
    if field == "eventId":
        return raw.replace(b"9f3b8d8d", b"\\ud8009f3b8d8d")
    if field == "entity.ip":
        return raw.replace(b"192.168.21.225", b"192.168.21.225\\ud800")
    if field == "detectionId":
        return raw.replace(b"det-fixture-rule20", b"det-\\udfff-fixture-rule20")
    raise AssertionError(f"unknown field {field}")


@pytest.mark.parametrize("field", ["label", "eventId", "entity.ip", "detectionId"])
def test_detection_with_lone_surrogate_is_rejected_as_contract_error(field):
    # Lone UTF-16 surrogates survive JSON parsing but crash the ensure_ascii=False merge
    # serialization with UnicodeEncodeError; the boundary must reject them up front so the
    # relay drops the one poisoned detection instead of reconnect-looping.
    with pytest.raises(DetectionContractError, match="lone Unicode surrogates"):
        parse_detection(surrogate_poisoned_detection(field))


def test_detection_with_lone_surrogate_in_key_is_rejected():
    raw = detection_bytes().replace(b'"label"', b'"lab\\ud800el"')
    with pytest.raises(DetectionContractError, match="lone Unicode surrogates"):
        parse_detection(raw)


def cache_with_detection(**overrides) -> DetectionCache:
    cache = DetectionCache("UC5")
    cache.add(parse_detection(detection_bytes(**overrides)))
    return cache


def test_cache_matches_same_entity_overlapping_window_and_related_alert():
    cache = cache_with_detection()

    assert [detection.detection_id for detection in cache.matches(load_fixture())] == ["det-fixture-rule20"]


def test_cache_uses_interval_overlap_not_only_first_observed():
    cache = cache_with_detection()
    bundle = load_fixture()
    observed = next(obj for obj in bundle["objects"] if obj["type"] == "observed-data")
    observed["first_observed"] = "2023-05-09T12:54:09.000Z"
    observed["last_observed"] = "2023-05-09T12:54:20.000Z"
    assert cache.matches(bundle)

    observed["first_observed"] = "2023-05-09T12:54:11.000Z"
    assert cache.matches(bundle) == []


def observed_times(bundle, first: str, last: str) -> dict:
    observed = next(obj for obj in bundle["objects"] if obj["type"] == "observed-data")
    observed["first_observed"] = first
    observed["last_observed"] = last
    return bundle


def test_cache_window_end_is_exclusive_like_the_producer():
    cache = cache_with_detection()

    # The fixture detection window is [12:54:00, 12:54:10): an alert exactly at the end
    # boundary belongs to the next window and must not match.
    exactly_at_end = observed_times(load_fixture(), "2023-05-09T12:54:10.000Z", "2023-05-09T12:54:10.000Z")
    assert cache.matches(exactly_at_end) == []

    spanning_from_end = observed_times(load_fixture(), "2023-05-09T12:54:10.000Z", "2023-05-09T12:54:30.000Z")
    assert cache.matches(spanning_from_end) == []

    just_inside_end = observed_times(load_fixture(), "2023-05-09T12:54:09.999Z", "2023-05-09T12:54:09.999Z")
    assert cache.matches(just_inside_end)


def test_cache_window_start_is_inclusive():
    cache = cache_with_detection()

    exactly_at_start = observed_times(load_fixture(), "2023-05-09T12:54:00.000Z", "2023-05-09T12:54:00.000Z")
    assert cache.matches(exactly_at_start)

    just_before_start = observed_times(load_fixture(), "2023-05-09T12:53:59.999Z", "2023-05-09T12:53:59.999Z")
    assert cache.matches(just_before_start) == []


def test_cache_rejects_entity_mismatch_wrong_uc_and_unrelated_alert():
    entity_miss = cache_with_detection(payload={"entity": {"ip": "192.168.21.254", "assetId": None}})
    assert entity_miss.matches(load_fixture()) == []

    wrong_uc = DetectionCache("UC1")
    wrong_uc.add(parse_detection(detection_bytes()))
    assert len(wrong_uc) == 0

    unrelated = cache_with_detection(
        payload={"relatedRuleAlerts": ["bundle--00000000-0000-4000-8000-000000000000"]}
    )
    assert unrelated.matches(load_fixture()) == []

    without_related = cache_with_detection(payload={"relatedRuleAlerts": []})
    assert without_related.matches(load_fixture())


def test_cache_accepts_producer_rule_id_references_as_well_as_bundle_ids():
    by_rule_id = cache_with_detection(payload={"relatedRuleAlerts": ["20"]})
    assert by_rule_id.matches(load_fixture())

    wrong_rule_id = cache_with_detection(payload={"relatedRuleAlerts": ["231"]})
    assert wrong_rule_id.matches(load_fixture()) == []


def test_cache_is_idempotent_by_event_id_and_bounded():
    cache = DetectionCache("UC5", max_size=2)
    first = parse_detection(detection_bytes())
    assert cache.add(first) is True
    assert cache.add(first) is False
    assert len(cache) == 1

    for event_id, detection_id in (("event-2", "det-2"), ("event-3", "det-3")):
        cache.add(parse_detection(detection_bytes(eventId=event_id, payload={"detectionId": detection_id})))
    assert len(cache) == 2
    assert [detection.detection_id for detection in cache.matches(load_fixture())] == ["det-2", "det-3"]


def test_cache_ignores_alerts_with_inverted_or_missing_times():
    cache = cache_with_detection()
    bundle = load_fixture()
    observed = next(obj for obj in bundle["objects"] if obj["type"] == "observed-data")
    observed["first_observed"] = "2023-05-09T12:54:08.000Z"
    observed["last_observed"] = "2023-05-09T12:54:07.000Z"
    assert cache.matches(bundle) == []

    observed["first_observed"] = None
    observed["last_observed"] = None
    observed["created"] = None
    assert cache.matches(bundle) == []


def test_cache_ignores_alerts_with_overflowing_observed_times():
    # Instants like 0001-01-01T00:00:00+01:00 are valid RFC 3339 but shift outside the
    # representable datetime range in UTC; matches must treat them as unparseable
    # (no detection match) instead of letting OverflowError escape into the relay.
    cache = cache_with_detection()
    bundle = load_fixture()
    observed = next(obj for obj in bundle["objects"] if obj["type"] == "observed-data")

    observed["first_observed"] = "0001-01-01T00:00:00+01:00"
    assert cache.matches(bundle) == []

    observed["first_observed"] = "2023-05-09T12:54:05.000Z"
    observed["last_observed"] = "9999-12-31T23:59:59-01:00"
    assert cache.matches(bundle) == []
