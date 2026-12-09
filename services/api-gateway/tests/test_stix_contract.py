from __future__ import annotations

import json
from pathlib import Path

import pytest
from stix2validator import ValidationOptions, validate_instance

from scripts.validate_stix_fixtures import validate_file
from secanod_api_gateway.detections import DetectionCache, parse_detection
from secanod_api_gateway.stix import (
    MAX_BUNDLE_NESTING_DEPTH,
    StixContractError,
    address_values,
    alert_timestamp,
    apply_gateway_rules,
    attack_extension,
    attack_object,
    canonical_json_bytes,
    json_nesting_depth,
    load_bundle,
    merge_detections_into_bundle,
    priority_of,
    probe_id,
    rule_id_of,
)
from tests.conftest import bundle_bytes, compact_fixture, load_fixture, make_config
from tests.detection_fixtures import detection_bytes


def test_all_committed_fixture_bundles_are_oasis_valid():
    files = sorted(Path("fixtures/stix/d1").glob("*.json"))
    assert files
    for path in files:
        assert validate_file(path) == []


def test_extracts_mmt_contract_fields():
    bundle = load_fixture()
    attack = attack_object(bundle)
    assert attack is not None
    assert rule_id_of(attack) == "20"
    assert priority_of(bundle) == "high"
    assert address_values(bundle)[:2] == ["192.168.21.225", "192.168.21.128"]


def test_default_relay_is_byte_exact_pass_through():
    raw = compact_fixture()
    assert apply_gateway_rules(raw, make_config()) == raw


def test_include_exclude_and_min_priority_filters():
    raw = compact_fixture()
    config = make_config(filters={"include_rules": ["4"], "exclude_rules": [], "min_priority": "low"})
    assert apply_gateway_rules(raw, config) is None

    config = make_config(filters={"include_rules": [], "exclude_rules": ["20"], "min_priority": "low"})
    assert apply_gateway_rules(raw, config) is None

    config = make_config(filters={"include_rules": [], "exclude_rules": [], "min_priority": "critical"})
    assert apply_gateway_rules(raw, config) is None

    config = make_config(filters={"include_rules": ["20"], "exclude_rules": [], "min_priority": "high"})
    assert apply_gateway_rules(raw, config) == raw


def test_priority_override_changes_only_priority_and_keeps_ids():
    raw = compact_fixture()
    config = make_config(priority_overrides={"20": "critical"})
    changed_raw = apply_gateway_rules(raw, config)
    assert changed_raw is not None
    assert changed_raw != raw
    original = json.loads(raw)
    changed = json.loads(changed_raw)
    assert changed["id"] == original["id"]
    assert [obj["id"] for obj in changed["objects"]] == [obj["id"] for obj in original["objects"]]
    assert priority_of(changed) == "critical"
    original_without_priority = json.loads(canonical_json_bytes(original))
    original_without_priority["objects"][-1]["extensions"]["x-attack-type-ext"]["priority"] = "critical"
    assert changed == original_without_priority


def detections_enabled_config(**changes):
    sources = {
        "rule-alerts": {"enabled": True, "topic": "secanod.int.rule-alerts"},
        "detections": {"enabled": True, "topic": "secanod.int.detections"},
    }
    return make_config(sources=sources, **changes)


def cache_with_detections(*values: bytes) -> DetectionCache:
    cache = DetectionCache("UC5")
    for value in values:
        cache.add(parse_detection(value))
    return cache


def assert_oasis_valid(bundle: dict) -> None:
    result = validate_instance(bundle, ValidationOptions(version="2.1"))
    assert result.is_valid, result.errors


def test_matching_detection_is_merged_into_valid_stix_bundle():
    raw = compact_fixture()
    cache = cache_with_detections(detection_bytes())

    merged_raw = apply_gateway_rules(raw, detections_enabled_config(), cache)

    assert merged_raw is not None
    assert merged_raw != raw
    assert apply_gateway_rules(raw, detections_enabled_config(), cache) == merged_raw
    original = json.loads(raw)
    merged = json.loads(merged_raw)
    assert merged["id"] == original["id"]
    assert [obj["id"] for obj in merged["objects"]] == [obj["id"] for obj in original["objects"]]
    ext = attack_extension(merged)
    assert ext["priority"] == "high"
    assert ext["detections"] == [
        {
            "detection_id": "det-fixture-rule20",
            "event_id": "9f3b8d8d-84b5-4bb1-a58f-4f2f4f879001",
            "event_type": "AnomalyClassified",
            "label": "brute-force",
            "confidence": 0.87,
            "priority": "critical",
        }
    ]
    attack = attack_object(merged)
    assert attack is not None
    assert attack["created"] == attack_object(original)["created"]
    assert attack["modified"] == "2023-05-09T12:54:06.000Z"
    assert_oasis_valid(merged)


@pytest.mark.parametrize(
    "detection_timestamp",
    ["2023-05-09T12:54:01.000Z", "2023-05-09T12:54:05.358Z"],
    ids=["before-original-modified", "equal-to-original-modified"],
)
def test_merge_advances_modified_when_detection_is_not_newer(detection_timestamp):
    raw = compact_fixture()
    original_attack = attack_object(load_fixture())
    assert original_attack is not None
    cache = cache_with_detections(detection_bytes(timestamp=detection_timestamp))

    merged_raw = apply_gateway_rules(raw, detections_enabled_config(), cache)

    assert merged_raw is not None
    merged = json.loads(merged_raw)
    attack = attack_object(merged)
    assert attack is not None
    assert attack["created"] == original_attack["created"]
    assert attack["modified"] == "2023-05-09T12:54:05.359Z"
    assert attack["modified"] > original_attack["modified"]
    assert attack["modified"] >= attack["created"]
    assert_oasis_valid(merged)


@pytest.mark.parametrize(
    "detection_timestamp",
    ["2023-05-09T12:54:05.358001Z", "2023-05-09T12:54:05.358999Z"],
    ids=["one-microsecond-later", "sub-millisecond-later"],
)
def test_merge_does_not_truncate_microsecond_precision_to_existing_modified(detection_timestamp):
    cache = cache_with_detections(detection_bytes(timestamp=detection_timestamp))

    merged_raw = apply_gateway_rules(compact_fixture(), detections_enabled_config(), cache)

    assert merged_raw is not None
    merged = json.loads(merged_raw)
    attack = attack_object(merged)
    assert attack is not None
    assert attack["modified"] == "2023-05-09T12:54:05.359Z"
    assert_oasis_valid(merged)


def test_merge_treats_overflowing_attack_instants_as_unparseable():
    # created/modified instants near the datetime limits overflow when normalized to UTC;
    # the merge must ignore them (detection timestamps alone decide modified) rather than
    # letting OverflowError escape into the relay.
    bundle = load_fixture()
    attack = attack_object(bundle)
    assert attack is not None
    attack["created"] = "0001-01-01T00:00:00+01:00"
    attack["modified"] = "9999-12-31T23:59:59-01:00"
    raw = json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    cache = cache_with_detections(detection_bytes())

    merged_raw = apply_gateway_rules(raw, detections_enabled_config(), cache)

    assert merged_raw is not None
    merged_attack = attack_object(json.loads(merged_raw))
    assert merged_attack is not None
    assert merged_attack["created"] == "0001-01-01T00:00:00+01:00"
    assert merged_attack["modified"] == "2023-05-09T12:54:06.000Z"


def test_merge_preserves_configured_priority_override():
    cache = cache_with_detections(detection_bytes())
    merged_raw = apply_gateway_rules(
        compact_fixture(), detections_enabled_config(priority_overrides={"20": "low"}), cache
    )

    assert merged_raw is not None
    ext = attack_extension(json.loads(merged_raw))
    assert ext["priority"] == "low"
    assert ext["detections"][0]["priority"] == "critical"


def test_merged_bundle_id_is_stable_when_cached_match_set_changes():
    raw = compact_fixture()
    source_id = json.loads(raw)["id"]
    config = detections_enabled_config()
    cache = DetectionCache("UC5")

    unmatched_raw = apply_gateway_rules(raw, config, cache)
    cache.add(parse_detection(detection_bytes(eventId="event-1", payload={"detectionId": "det-1"})))
    one_match_raw = apply_gateway_rules(raw, config, cache)
    cache.add(parse_detection(detection_bytes(eventId="event-2", payload={"detectionId": "det-2"})))
    two_matches_raw = apply_gateway_rules(raw, config, cache)

    assert unmatched_raw == raw
    assert one_match_raw is not None
    assert two_matches_raw is not None
    assert json.loads(one_match_raw)["id"] == source_id
    assert json.loads(two_matches_raw)["id"] == source_id
    assert len(attack_extension(json.loads(one_match_raw))["detections"]) == 1
    assert len(attack_extension(json.loads(two_matches_raw))["detections"]) == 2


def test_detection_merge_orders_entries_deterministically():
    first = detection_bytes(eventId="event-1", payload={"detectionId": "det-1"})
    second = detection_bytes(eventId="event-2", payload={"detectionId": "det-2"})

    forward = cache_with_detections(first, second)
    reverse = cache_with_detections(second, first)
    forward_raw = apply_gateway_rules(compact_fixture(), detections_enabled_config(), forward)
    reverse_raw = apply_gateway_rules(compact_fixture(), detections_enabled_config(), reverse)

    assert forward_raw == reverse_raw
    ext = attack_extension(json.loads(forward_raw))
    assert [(entry["event_id"], entry["detection_id"]) for entry in ext["detections"]] == [
        ("event-1", "det-1"),
        ("event-2", "det-2"),
    ]


def test_non_matching_detection_keeps_enabled_relay_bytes_exact():
    cache = cache_with_detections(
        detection_bytes(payload={"entity": {"ip": "192.168.21.254", "assetId": None}})
    )

    assert apply_gateway_rules(compact_fixture(), detections_enabled_config(), cache) == compact_fixture()


def test_detection_cache_is_ignored_when_flag_is_off():
    raw = compact_fixture()
    cache = cache_with_detections(detection_bytes())

    assert apply_gateway_rules(raw, make_config(), cache) == raw


def test_malformed_message_is_rejected():
    with pytest.raises(StixContractError):
        apply_gateway_rules(b"not-json", make_config())


def attack_of(bundle: dict) -> dict:
    return next(obj for obj in bundle["objects"] if obj["type"] == "x-attack-type")


def without_attack(bundle: dict) -> dict:
    bundle["objects"] = [obj for obj in bundle["objects"] if obj["type"] != "x-attack-type"]
    return bundle


@pytest.mark.parametrize(
    ("make_raw", "message"),
    [
        (lambda b: b"[]", "not a STIX bundle"),
        (lambda b: json.dumps({**b, "type": "report"}).encode(), "not a STIX bundle"),
        (lambda b: json.dumps({k: v for k, v in b.items() if k != "id"}).encode(), "not a STIX bundle"),
        (lambda b: json.dumps({**b, "objects": {}}).encode(), "no objects list"),
        (lambda b: json.dumps(without_attack(b)).encode(), "no x-attack-type object"),
        (lambda b: "not json either", "not JSON"),
    ],
    ids=["json-array", "not-bundle-type", "missing-id", "objects-not-list", "no-attack", "str-not-json"],
)
def test_load_bundle_rejects_non_contract_messages(make_raw, message):
    with pytest.raises(StixContractError, match=message):
        load_bundle(make_raw(load_fixture()))


@pytest.mark.parametrize(
    "refs",
    [
        [],
        None,
        [{"source_name": "capec", "external_id": "CAPEC-1"}],
        [{"source_name": "mmt-security"}],
        [{"source_name": "mmt-security", "external_id": None}],
        ["mmt-security"],
    ],
    ids=["empty", "null", "other-source", "missing-id", "null-id", "not-a-dict"],
)
def test_rule_id_requires_mmt_security_external_id(refs):
    with pytest.raises(StixContractError, match="no mmt-security external_id"):
        rule_id_of({"type": "x-attack-type", "external_references": refs})


def test_rule_id_skips_other_references_and_stringifies_numeric_id():
    attack = {
        "external_references": [
            {"source_name": "capec", "external_id": "CAPEC-1"},
            {"source_name": "mmt-security", "external_id": 20},
        ]
    }
    assert rule_id_of(attack) == "20"


def test_numeric_rule_id_in_bundle_matches_string_filters():
    bundle = load_fixture()
    attack_of(bundle)["external_references"][0]["external_id"] = 20
    raw = canonical_json_bytes(bundle)
    assert apply_gateway_rules(raw, make_config(filters={"exclude_rules": ["20"]})) is None
    assert apply_gateway_rules(raw, make_config(filters={"include_rules": ["20"]})) == raw


def test_priority_of_requires_attack_object():
    with pytest.raises(StixContractError, match="no x-attack-type object"):
        priority_of({"type": "bundle", "objects": []})


@pytest.mark.parametrize(
    "ext",
    [{}, {"priority": 3}, "not-a-dict", None],
    ids=["no-priority", "numeric-priority", "ext-not-dict", "ext-null"],
)
def test_alert_without_usable_priority_is_dropped(ext):
    bundle = load_fixture()
    attack_of(bundle)["extensions"]["x-attack-type-ext"] = ext
    assert priority_of(bundle) == ""
    assert apply_gateway_rules(canonical_json_bytes(bundle), make_config()) is None


def test_unknown_priority_is_dropped():
    assert apply_gateway_rules(bundle_bytes(priority="urgent"), make_config()) is None


def test_priority_is_case_insensitive_and_bytes_are_kept():
    raw = bundle_bytes(priority="HIGH")
    assert apply_gateway_rules(raw, make_config(filters={"min_priority": "high"})) == raw


def test_override_equal_to_current_priority_keeps_bytes_exact():
    raw = compact_fixture()
    assert apply_gateway_rules(raw, make_config(priority_overrides={"20": "high"})) == raw


def test_override_for_other_rule_keeps_bytes_exact():
    raw = compact_fixture()
    assert apply_gateway_rules(raw, make_config(priority_overrides={"4": "critical"})) == raw


def test_override_output_is_canonical_compact_json():
    pretty = json.dumps(load_fixture(), indent=2).encode()
    changed = apply_gateway_rules(pretty, make_config(priority_overrides={"20": "medium"}))
    assert changed is not None
    assert changed == canonical_json_bytes(json.loads(changed))
    assert priority_of(json.loads(changed)) == "medium"


def test_override_keeps_non_ascii_text_unescaped():
    bundle = load_fixture()
    attack_of(bundle)["name"] = "Détection ICMP"
    changed = apply_gateway_rules(canonical_json_bytes(bundle), make_config(priority_overrides={"20": "low"}))
    assert changed is not None
    assert "Détection ICMP".encode() in changed


def test_probe_id_and_timestamp_from_fixture():
    bundle = load_fixture()
    assert probe_id(bundle) == 3
    assert alert_timestamp(bundle)


def test_probe_id_and_timestamp_fall_back_to_empty():
    bundle = load_fixture()
    identity = next(obj for obj in bundle["objects"] if obj["type"] == "identity")
    identity["extensions"]["x-probe-id-ext"] = "not-a-dict"
    assert probe_id(bundle) == ""
    assert probe_id({"type": "bundle", "objects": []}) == ""
    assert alert_timestamp({"type": "bundle", "objects": []}) == ""


def test_address_values_ignore_non_ip_and_dangling_refs():
    bundle = load_fixture()
    observed = next(obj for obj in bundle["objects"] if obj["type"] == "observed-data")
    observed["object_refs"] = [*observed["object_refs"], "ipv4-addr--missing", attack_of(bundle)["id"]]
    assert address_values(bundle) == address_values(load_fixture())


def bundle_with_object_refs(refs) -> dict:
    bundle = load_fixture()
    observed = next(obj for obj in bundle["objects"] if obj["type"] == "observed-data")
    observed["object_refs"] = refs
    return bundle


@pytest.mark.parametrize(
    "refs",
    [7, [[]], [7], [None], "ipv4-addr--x", {"ref": "ipv4-addr--x"}],
    ids=["int", "unhashable-list-item", "int-item", "none-item", "string", "dict"],
)
def test_address_values_rejects_malformed_object_refs(refs):
    with pytest.raises(StixContractError, match="object_refs"):
        address_values(bundle_with_object_refs(refs))


@pytest.mark.parametrize("obj_id", [["x"], None, 7], ids=["list", "missing", "int"])
def test_address_values_rejects_non_string_object_ids(obj_id):
    bundle = load_fixture()
    if obj_id is None:
        bundle["objects"][0].pop("id", None)
    else:
        bundle["objects"][0]["id"] = obj_id
    with pytest.raises(StixContractError, match="object id"):
        address_values(bundle)


@pytest.mark.parametrize("refs", [7, [[]]], ids=["int", "unhashable-list-item"])
def test_enabled_detections_raise_contract_error_for_malformed_object_refs(refs):
    raw = canonical_json_bytes(bundle_with_object_refs(refs))
    cache = cache_with_detections(detection_bytes())
    with pytest.raises(StixContractError, match="object_refs"):
        apply_gateway_rules(raw, detections_enabled_config(), cache)


def test_flag_off_passes_malformed_object_refs_bytes_exact():
    raw = canonical_json_bytes(bundle_with_object_refs(7))
    cache = cache_with_detections(detection_bytes())
    assert apply_gateway_rules(raw, make_config(), cache) == raw
    assert apply_gateway_rules(raw, make_config()) == raw


def dropped_by_gateway_rules(raw: bytes) -> bool:
    """The relay drops a message when the rules return None or raise StixContractError."""

    try:
        return apply_gateway_rules(raw, make_config(priority_overrides={"20": "critical"})) is None
    except StixContractError:
        return True


def test_bundle_with_non_dict_extensions_is_dropped_as_malformed():
    bundle = load_fixture()
    attack_of(bundle)["extensions"] = ["x-attack-type-ext"]
    assert dropped_by_gateway_rules(canonical_json_bytes(bundle))


@pytest.mark.parametrize(
    "refs",
    [5, "mmt-security", {"source_name": "mmt-security", "external_id": "20"}],
    ids=["integer", "string", "dict"],
)
def test_rule_id_rejects_non_list_external_references(refs):
    with pytest.raises(StixContractError, match="external_references is not a list"):
        rule_id_of({"type": "x-attack-type", "external_references": refs})


def test_bundle_with_non_list_external_references_is_dropped_as_malformed():
    bundle = load_fixture()
    attack_of(bundle)["external_references"] = 5
    assert dropped_by_gateway_rules(canonical_json_bytes(bundle))


def test_invalid_utf8_message_is_dropped_as_malformed():
    invalid_utf8_messages = [
        b"\x80\x81 not utf-8",
        b"\xff\xfe\x00",
        b'{"type":"bundle","id":"x","objects":[],"name":"\xff"}',
    ]
    for raw in invalid_utf8_messages:
        assert dropped_by_gateway_rules(raw)


@pytest.mark.parametrize(
    "raw",
    [
        compact_fixture().replace(b"MMT-Probe 3", b"MMT-Probe 3\\ud800"),  # value
        compact_fixture().replace(b'"name"', b'"na\\udfffme"', 1),  # key
        compact_fixture().replace(b"192.168.21.225", b"192.168.21.225\\udc00"),  # low surrogate
    ],
    ids=["surrogate-in-value", "surrogate-in-key", "low-surrogate"],
)
def test_load_bundle_rejects_lone_surrogates(raw):
    # Lone UTF-16 surrogates survive JSON parsing but cannot be encoded back to UTF-8;
    # the boundary rejects them so merge serialization can never hit UnicodeEncodeError.
    with pytest.raises(StixContractError, match="lone Unicode surrogates"):
        load_bundle(raw)


def test_surrogate_poisoned_alert_is_dropped_by_gateway_rules():
    raw = compact_fixture().replace(b"MMT-Probe 3", b"MMT-Probe 3\\ud800")
    with pytest.raises(StixContractError, match="lone Unicode surrogates"):
        apply_gateway_rules(raw, detections_enabled_config(), cache_with_detections(detection_bytes()))


def test_canonical_json_bytes_raises_contract_error_not_unicode_error_for_surrogates():
    # Defense in depth: even if a surrogate reaches serialization through a path that skips
    # the input boundary, the failure must surface as a contract error (per-message drop),
    # never as a UnicodeEncodeError escaping into the relay's transport-error reconnect path.
    bundle = {"type": "bundle", "id": "bundle--x", "objects": [], "name": "bad\ud800"}
    with pytest.raises(StixContractError, match="serialized"):
        canonical_json_bytes(bundle)


def nested_lists(depth: int):
    value = 1
    for _ in range(depth):
        value = [value]
    return value


def bundle_bytes_with_nested_custom_property(depth: int) -> bytes:
    bundle = load_fixture()
    attack_of(bundle)["x_deep"] = nested_lists(depth)
    return json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def test_deeply_nested_bundle_is_byte_exact_pass_through_when_no_rewrite_applies():
    raw = bundle_bytes_with_nested_custom_property(500)
    assert json_nesting_depth(json.loads(raw)) > MAX_BUNDLE_NESTING_DEPTH

    assert load_bundle(raw)["type"] == "bundle"
    assert apply_gateway_rules(raw, make_config()) == raw
    assert apply_gateway_rules(raw, detections_enabled_config(), DetectionCache("UC5")) == raw


@pytest.mark.parametrize(
    "raw",
    [b"[" * 10000 + b"]" * 10000, b"9" * 5000],
    ids=["parser-recursion-limit", "integer-digit-limit"],
)
def test_load_bundle_converts_parser_runtime_errors_to_contract_errors(raw):
    with pytest.raises(StixContractError, match="not JSON"):
        load_bundle(raw)


def test_load_bundle_accepts_nesting_up_to_the_bound():
    raw = bundle_bytes_with_nested_custom_property(50)
    assert json_nesting_depth(json.loads(raw)) <= MAX_BUNDLE_NESTING_DEPTH
    assert load_bundle(raw)["type"] == "bundle"


def test_merge_detections_into_bundle_raises_contract_error_instead_of_recursion_error():
    # Defense in depth: even an in-memory bundle that skips the input boundary must not turn
    # the copy inside merge_detections_into_bundle into an escaping RecursionError.
    bundle = load_fixture()
    attack_of(bundle)["x_deep"] = nested_lists(600)
    with pytest.raises(StixContractError, match="nested too deeply"):
        merge_detections_into_bundle(bundle, [])


def test_merge_preserves_moderately_nested_custom_property():
    cache = cache_with_detections(detection_bytes())
    raw = bundle_bytes_with_nested_custom_property(50)

    merged_raw = apply_gateway_rules(raw, detections_enabled_config(), cache)

    assert merged_raw is not None
    merged = json.loads(merged_raw)
    assert attack_of(merged)["x_deep"] == nested_lists(50)
    assert attack_extension(merged)["detections"]
