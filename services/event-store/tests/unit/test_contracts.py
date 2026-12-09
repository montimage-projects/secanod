import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from secanod_event_store.contracts import (
    parse_alert_message,
    parse_datetime,
    parse_detection_message,
    parse_feedback_message,
    split_envelope_and_bundle,
)
from secanod_event_store.models import ContractError

ROOT = Path(__file__).resolve().parents[2]


def load_json(name: str):
    return json.loads((ROOT / name).read_text())


def schema_validator(name: str):
    resources = []
    for path in (ROOT / "schemas").glob("*.schema.json"):
        data = json.loads(path.read_text())
        resources.append((data["$id"], Resource.from_contents(data, default_specification=DRAFT202012)))
    registry = Registry().with_resources(resources)
    schema = load_json(f"schemas/{name}")
    return jsonschema.validators.validator_for(schema)(schema, registry=registry)


def test_rule_alert_fixtures_are_schema_valid_and_parse():
    messages = load_json("fixtures/d1_alerts.json")
    validator = schema_validator("rule-alert-envelope.schema.json")
    parsed = []
    for message in messages:
        validator.validate(message)
        parsed.append(parse_alert_message(message, default_uc="UC1", default_data_class="internal"))

    assert {alert.rule_id for alert in parsed} == {"4", "5", "44", "230", "231"}
    first = parsed[0]
    assert first.stix_id.startswith("bundle--")
    assert first.priority == "high"
    assert first.src == "192.0.2.10"
    assert first.dst == "192.0.2.20"
    assert first.uc == "UC1"
    assert first.data_class == "internal"


def test_bare_probe_bundle_is_accepted_for_replay_compatibility():
    message = load_json("fixtures/d1_alerts.json")[0]
    alert = parse_alert_message(message["payload"], default_uc="UC1", default_data_class="internal")
    assert alert.stix_id == message["payload"]["id"]


def test_malformed_alert_envelope_is_rejected():
    message = load_json("fixtures/d1_alerts.json")[0]
    del message["eventId"]
    with pytest.raises(ContractError):
        parse_alert_message(message, default_uc="UC1", default_data_class="internal")


def test_detection_fixture_is_schema_valid_and_parses():
    message = load_json("fixtures/detections.json")[0]
    schema_validator("detection-envelope.schema.json").validate(message)
    detection = parse_detection_message(message, default_data_class="internal")
    assert detection.event_id == message["eventId"]
    assert detection.detection_id == "det-fixture-a1-manipulation"
    assert detection.entity == "192.0.2.20"
    assert detection.label == "brute-force"
    assert detection.uc == "UC1"


def test_detection_confidence_outside_contract_is_rejected():
    message = load_json("fixtures/detections.json")[0]
    message["payload"]["confidence"] = 1.1
    with pytest.raises(ContractError):
        parse_detection_message(message, default_data_class="internal")


# --- edge cases and error paths ------------------------------------------


def alert_message():
    return deepcopy(load_json("fixtures/d1_alerts.json")[0])


def detection_message():
    return deepcopy(load_json("fixtures/detections.json")[0])


def attack_of(message):
    return next(obj for obj in message["payload"]["objects"] if obj["type"] == "x-attack-type")


def parse_alert(message):
    return parse_alert_message(message, default_uc="UC9", default_data_class="internal")


def test_parse_datetime_normalises_to_utc():
    assert parse_datetime("2027-01-10T10:00:00", "f") == datetime(2027, 1, 10, 10, tzinfo=UTC)
    offset = datetime(2027, 1, 10, 12, tzinfo=timezone(timedelta(hours=2)))
    assert parse_datetime(offset, "f") == datetime(2027, 1, 10, 10, tzinfo=UTC)


@pytest.mark.parametrize("value", ["yesterday", None, 1700000000])
def test_parse_datetime_rejects_non_iso_values(value):
    with pytest.raises(ContractError, match="f "):
        parse_datetime(value, "f")


def test_split_accepts_single_item_list_and_nested_bundle():
    message = alert_message()
    envelope, bundle = split_envelope_and_bundle([message])
    assert envelope is message and bundle is message["payload"]
    nested = alert_message()
    nested["payload"] = {"bundle": nested["payload"]}
    assert split_envelope_and_bundle(nested)[1]["type"] == "bundle"


@pytest.mark.parametrize("message", ["text", [1, 2], 3])
def test_split_rejects_non_objects(message):
    with pytest.raises(ContractError, match="JSON object"):
        split_envelope_and_bundle(message)


def test_split_rejects_non_object_payload_and_non_bundle_payload():
    message = alert_message()
    message["payload"] = "bundle"
    with pytest.raises(ContractError, match="payload must be an object"):
        split_envelope_and_bundle(message)
    message["payload"] = {"type": "report"}
    with pytest.raises(ContractError, match="STIX bundle"):
        split_envelope_and_bundle(message)


def test_parse_alert_accepts_bytes_and_text():
    message = alert_message()
    assert parse_alert(json.dumps(message).encode()).stix_id == message["payload"]["id"]
    assert parse_alert(json.dumps(message)).stix_id == message["payload"]["id"]


def test_parse_alert_rejects_invalid_json_text():
    with pytest.raises(ContractError, match="not valid JSON"):
        parse_alert("{not json")


def test_parse_alert_requires_bundle_id():
    message = alert_message()
    message["payload"]["id"] = "report--1"
    with pytest.raises(ContractError, match="bundle-- id"):
        parse_alert(message)


def test_parse_alert_requires_attack_object():
    message = alert_message()
    message["payload"]["objects"] = [o for o in message["payload"]["objects"] if o["type"] != "x-attack-type"]
    with pytest.raises(ContractError, match="no x-attack-type"):
        parse_alert(message)


def test_parse_alert_falls_back_to_first_external_reference():
    message = alert_message()
    attack_of(message)["external_references"] = [{"source_name": "other", "external_id": "77"}]
    assert parse_alert(message).rule_id == "77"


@pytest.mark.parametrize("refs", [[], [{"source_name": "other"}], ["not-a-dict"]])
def test_parse_alert_requires_rule_id(refs):
    message = alert_message()
    attack_of(message)["external_references"] = refs
    with pytest.raises(ContractError, match="rule id"):
        parse_alert(message)


def test_parse_alert_requires_priority():
    message = alert_message()
    attack_of(message)["extensions"]["x-attack-type-ext"].pop("priority")
    with pytest.raises(ContractError, match="priority"):
        parse_alert(message)


def test_parse_alert_bundle_without_objects_list_has_no_attack():
    bundle = alert_message()["payload"]
    bundle["objects"] = {"not": "a list"}
    with pytest.raises(ContractError, match="no x-attack-type"):
        parse_alert(bundle)


def test_parse_alert_endpoints_without_session_use_address_order():
    message = alert_message()
    objects = message["payload"]["objects"]
    message["payload"]["objects"] = [o for o in objects if o["type"] != "x-mmt-session"]
    alert = parse_alert(message)
    assert (alert.src, alert.dst) == ("192.0.2.10", "192.0.2.20")


def test_parse_alert_single_ipv6_address_has_no_destination():
    message = alert_message()
    objects = [o for o in message["payload"]["objects"] if o["type"] not in {"x-mmt-session", "ipv4-addr"}]
    objects.append({"type": "ipv6-addr", "id": "ipv6-addr--1", "value": "2001:db8::1"})
    message["payload"]["objects"] = objects
    alert = parse_alert(message)
    assert (alert.src, alert.dst) == ("2001:db8::1", None)


def test_parse_alert_timestamp_is_stable_across_envelope_republication():
    message = alert_message()
    first = parse_alert(message)
    republished = deepcopy(message)
    republished["eventId"] = "evt-republished-same-stix-alert"
    republished["timestamp"] = "2027-01-10T12:34:56Z"

    second = parse_alert(republished)

    assert second.stix_id == first.stix_id
    assert second.timestamp == first.timestamp


def test_parse_alert_accepts_schema_valid_envelope_only_timestamp():
    # The published rule-alert schema does not require first_observed or
    # created on the bundle objects, so this shape is schema-valid input even
    # though its derived timestamp comes only from transport metadata. Such
    # alerts are the narrow class storage must deduplicate by STIX id.
    message = alert_message()
    for obj in message["payload"]["objects"]:
        if obj["type"] in {"observed-data", "x-attack-type"}:
            obj.pop("first_observed", None)
            obj.pop("created", None)
    schema_validator("rule-alert-envelope.schema.json").validate(message)
    republished = deepcopy(message)
    republished["eventId"] = "evt-republished-envelope-only-timestamp"
    republished["timestamp"] = "2027-01-10T12:34:56Z"
    schema_validator("rule-alert-envelope.schema.json").validate(republished)

    first = parse_alert(message)
    second = parse_alert(republished)

    assert first.timestamp == parse_datetime(message["timestamp"], "t")
    assert second.timestamp == parse_datetime(republished["timestamp"], "t")
    assert second.stix_id == first.stix_id
    assert second.timestamp != first.timestamp


def test_parse_alert_tags_come_from_bundle_then_defaults():
    bundle = alert_message()["payload"]
    assert (parse_alert(bundle).uc, parse_alert(bundle).data_class) == ("UC9", "internal")
    bundle["x_secanod_uc"] = "UC3"
    bundle["x_secanod_data_class"] = "public"
    assert (parse_alert(bundle).uc, parse_alert(bundle).data_class) == ("UC3", "public")


@pytest.mark.parametrize("value", ["restricted", "", None])
def test_parse_alert_rejects_undocumented_data_class(value):
    message = alert_message()
    message["payload"]["dataClass"] = value
    with pytest.raises(ContractError, match="alert dataClass"):
        parse_alert(message)


def test_parse_alert_rejects_invalid_default_data_class():
    message = alert_message()
    with pytest.raises(ContractError, match="alert dataClass"):
        parse_alert_message(message, default_uc="UC9", default_data_class="restricted")


def test_parse_alert_non_dict_extensions_is_a_contract_error():
    message = alert_message()
    attack_of(message)["extensions"] = ["x-attack-type-ext"]
    with pytest.raises(ContractError):
        parse_alert(message)


@pytest.mark.parametrize("extensions", ["x-attack-type-ext", 7, None])
def test_parse_alert_non_dict_extension_values_are_contract_errors(extensions):
    message = alert_message()
    attack_of(message)["extensions"] = extensions
    with pytest.raises(ContractError, match="extensions must be an object"):
        parse_alert(message)


def test_parse_alert_non_dict_attack_type_extension_is_a_contract_error():
    message = alert_message()
    attack_of(message)["extensions"]["x-attack-type-ext"] = ["priority"]
    with pytest.raises(ContractError, match="x-attack-type-ext must be an object"):
        parse_alert(message)


@pytest.mark.parametrize("refs", [7, {"source_name": "mmt-security", "external_id": "4"}])
def test_parse_alert_non_list_external_references_is_a_contract_error(refs):
    message = alert_message()
    attack_of(message)["external_references"] = refs
    with pytest.raises(ContractError):
        parse_alert(message)


@pytest.mark.parametrize("payload", [b"\xff\xfe{}", b'{"payload": "\xc3', b"\xed\xa0\x80"])
def test_parse_alert_invalid_utf8_is_a_contract_error(payload):
    with pytest.raises(ContractError, match="not valid UTF-8"):
        parse_alert(payload)


def test_parse_detection_accepts_bytes():
    message = detection_message()
    assert parse_detection_message(json.dumps(message).encode(), "internal").event_id == message["eventId"]


@pytest.mark.parametrize("payload", [b"\xff\xfe{}", b'{"payload": "\xc3', b"\xed\xa0\x80"])
def test_parse_detection_invalid_utf8_is_a_contract_error(payload):
    with pytest.raises(ContractError, match="not valid UTF-8"):
        parse_detection_message(payload, "internal")


@pytest.mark.parametrize(("raw", "match"), [("{bad", "not valid JSON"), ("[1]", "JSON object")])
def test_parse_detection_rejects_bad_json(raw, match):
    with pytest.raises(ContractError, match=match):
        parse_detection_message(raw, "internal")


def test_parse_detection_rejects_unsupported_event_type():
    message = detection_message()
    message["eventType"] = "SomethingElse"
    with pytest.raises(ContractError, match="unsupported detection eventType"):
        parse_detection_message(message, "internal")


def test_parse_detection_reports_missing_payload_keys():
    message = detection_message()
    del message["payload"]["label"]
    del message["payload"]["window"]
    with pytest.raises(ContractError, match="label, window"):
        parse_detection_message(message, "internal")


@pytest.mark.parametrize(
    ("entity", "expected"),
    [
        ({"ip": None, "assetId": "asset-7"}, "asset-7"),
        ({"site": "b"}, '{"site":"b"}'),
        ("host-1", "host-1"),
    ],
)
def test_parse_detection_entity_forms(entity, expected):
    message = detection_message()
    message["payload"]["entity"] = entity
    assert parse_detection_message(message, "internal").entity == expected


def test_parse_detection_without_window_end_uses_envelope_timestamp_and_data_class():
    message = detection_message()
    message["payload"]["window"] = "n/a"
    message["payload"]["dataClass"] = "public"
    detection = parse_detection_message(message, "internal")
    assert detection.timestamp == parse_datetime(message["timestamp"], "t")
    assert detection.data_class == "public"


@pytest.mark.parametrize("value", ["restricted", "", None])
def test_parse_detection_rejects_undocumented_data_class(value):
    message = detection_message()
    message["payload"]["dataClass"] = value
    with pytest.raises(ContractError, match="detection dataClass"):
        parse_detection_message(message, "internal")


@pytest.mark.parametrize("confidence", ["high", None])
def test_parse_detection_non_numeric_confidence_is_a_contract_error(confidence):
    message = detection_message()
    message["payload"]["confidence"] = confidence
    with pytest.raises(ContractError):
        parse_detection_message(message, "internal")


def test_parse_detection_oversized_integer_confidence_is_outside_contract():
    message = detection_message()
    message["payload"]["confidence"] = int("1" + "0" * 400)
    with pytest.raises(ContractError, match=r"outside \[0, 1\]"):
        parse_detection_message(message, "internal")


def feedback_envelope(feedback_type="false_positive"):
    payload = {
        "feedbackId": "fb-test-1",
        "uc": "UC1",
        "type": feedback_type,
        "dataClass": "internal",
        "operator": "analyst-1",
    }
    if feedback_type == "false_positive":
        payload.update(
            {
                "alertId": "bundle--11111111-1111-4111-8111-111111111111",
                "reason": "known scanner — traffic légitime",
            }
        )
    else:
        payload.update(
            {
                "window": {"start": "2027-01-10T10:00:00Z", "end": "2027-01-10T10:05:00Z"},
                "entity": {"ip": "192.0.2.20"},
                "expected": {"ruleId": "44", "mitre": "T1110"},
                "evidenceRef": "evidence://synthetic/fn-1",
                "reason": "missed brute force",
            }
        )
    return {
        "eventId": "evt-feedback-1",
        "eventType": "AlertFeedbackSubmitted",
        "eventSource": "secanod-api-gateway",
        "timestamp": "2027-01-10T10:06:00Z",
        "specVersion": "1.0",
        "payload": payload,
    }


def test_false_positive_feedback_envelope_parses():
    record = parse_feedback_message(feedback_envelope(), default_data_class="public")
    assert record.feedback_id == "fb-test-1"
    assert record.type == "false_positive"
    assert record.alert_id == "bundle--11111111-1111-4111-8111-111111111111"
    assert record.rule_id is None
    assert record.reason == "known scanner — traffic légitime"
    assert record.data_class == "internal"
    assert record.payload["operator"] == "analyst-1"


def test_false_negative_feedback_envelope_parses_expected_rule():
    record = parse_feedback_message(feedback_envelope("false_negative"), default_data_class="internal")
    assert record.type == "false_negative"
    assert record.rule_id == "44"
    assert record.evidence_ref == "evidence://synthetic/fn-1"


@pytest.mark.parametrize(
    ("key", "match"),
    [
        ("feedbackId", "missing keys"),
        ("uc", "missing keys"),
        ("type", "missing keys"),
    ],
)
def test_feedback_rejects_missing_required_payload_keys(key, match):
    message = feedback_envelope()
    del message["payload"][key]
    with pytest.raises(ContractError, match=match):
        parse_feedback_message(message, default_data_class="internal")


@pytest.mark.parametrize(
    ("mutation", "match"),
    [
        (lambda m: m.update({"eventType": "Other"}), "AlertFeedbackSubmitted"),
        (lambda m: m["payload"].update({"type": "uncertain"}), "false_positive or false_negative"),
        (lambda m: m["payload"].pop("alertId"), "alertId"),
        (lambda m: m["payload"].pop("reason"), "reason"),
    ],
)
def test_false_positive_feedback_validation_errors(mutation, match):
    message = feedback_envelope()
    mutation(message)
    with pytest.raises(ContractError, match=match):
        parse_feedback_message(message, default_data_class="internal")


@pytest.mark.parametrize(
    ("mutation", "match"),
    [
        (lambda m: m["payload"].pop("window"), "window object"),
        (lambda m: m["payload"].pop("entity"), "entity"),
        (lambda m: m["payload"].update({"expected": {}}), "expected ruleId or mitre"),
        (lambda m: m["payload"].pop("evidenceRef"), "evidenceRef"),
    ],
)
def test_false_negative_feedback_validation_errors(mutation, match):
    message = feedback_envelope("false_negative")
    mutation(message)
    with pytest.raises(ContractError, match=match):
        parse_feedback_message(message, default_data_class="internal")


def test_false_negative_feedback_rejects_inverted_window():
    message = feedback_envelope("false_negative")
    message["payload"]["window"] = {"start": "2027-01-10T10:05:00Z", "end": "2027-01-10T10:00:00Z"}
    with pytest.raises(ContractError, match="window end"):
        parse_feedback_message(message, default_data_class="internal")


def test_feedback_rejects_invalid_json_and_non_object():
    with pytest.raises(ContractError, match="not valid JSON"):
        parse_feedback_message("{not json", default_data_class="internal")
    with pytest.raises(ContractError, match="JSON object"):
        parse_feedback_message([], default_data_class="internal")


@pytest.mark.parametrize(
    ("key", "value", "match"),
    [
        ("dataClass", "partner-private", "dataClass"),
        ("dataClass", "", "dataClass"),
        ("dataClass", None, "dataClass"),
        ("reason", 42, "requires a non-empty reason"),
        ("evidenceRef", 42, "evidenceRef must be a string"),
    ],
)
def test_feedback_rejects_wrong_optional_scalar_types(key, value, match):
    message = feedback_envelope()
    message["payload"][key] = value
    with pytest.raises(ContractError, match=match):
        parse_feedback_message(message, default_data_class="internal")


def test_feedback_rejects_non_object_expected():
    message = feedback_envelope()
    message["payload"]["expected"] = "rule-44"
    with pytest.raises(ContractError, match="expected must be an object"):
        parse_feedback_message(message, default_data_class="internal")
