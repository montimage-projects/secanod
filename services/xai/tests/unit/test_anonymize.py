from __future__ import annotations

import json
import re

import pytest

from secanod_xai.anonymize import ExternalPayloadAnonymizer
from secanod_xai.models import Alert, AlertKind, EvidenceBundle, EvidenceItem


def test_anonymize_redacts_nested_identifiers_without_mutating_the_source():
    payload = {
        "alert": {"id": "bundle--914668fc-4392-4933-a45f-08e54ddea3be", "uc": "UC5"},
        "evidence": [
            {
                "id": "ev-1",
                "ref": "bundle--914668fc-4392-4933-a45f-08e54ddea3be",
                "timestamp": 1700000004.1,
                "attributes": {
                    "source_ip": "10.0.0.11",
                    "asset_id": "charger-01",
                    "chargePointId": "cp-01",
                    "note": "10.0.0.11 contacted operator@example.test from https://charging.example.test/cp1 via charger-backend.example.test",
                },
            }
        ],
    }
    original = json.dumps(payload, sort_keys=True)

    anonymized = ExternalPayloadAnonymizer(time_base=1700000004.0).anonymize(payload)
    serialized = json.dumps(anonymized, sort_keys=True)

    assert json.dumps(payload, sort_keys=True) == original
    assert anonymized["evidence"][0]["id"] == "ev-1"
    assert anonymized["evidence"][0]["timestamp"] == 0.1
    for sensitive in (
        "bundle--914668fc-4392-4933-a45f-08e54ddea3be",
        "UC5",
        "10.0.0.11",
        "charger-01",
        "cp-01",
        "operator@example.test",
        "https://charging.example.test/cp1",
        "charger-backend.example.test",
    ):
        assert sensitive not in serialized
    assert re.search(r"<identifier-[0-9a-f]{8}-\d+>", serialized)
    assert re.search(r"<ip-[0-9a-f]{8}-\d+>", serialized)
    assert re.search(r"<asset-[0-9a-f]{8}-\d+>", serialized)


def test_anonymize_redacts_ipv6_and_mac_addresses():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {"attributes": {"note": "2001:db8::10 uses aa:bb:cc:dd:ee:ff"}}
    )
    serialized = json.dumps(anonymized)
    assert "2001:db8::10" not in serialized
    assert "aa:bb:cc:dd:ee:ff" not in serialized
    assert serialized.count("<ip-") == 1
    assert serialized.count("<mac-") == 1


def test_restore_maps_llm_tokens_back_to_local_identifiers():
    anonymizer = ExternalPayloadAnonymizer()
    token = anonymizer.register("ip", "10.0.0.11")

    restored = anonymizer.restore({"text": f"Inspect {token}", "items": [token]})

    assert restored == {"text": "Inspect 10.0.0.11", "items": ["10.0.0.11"]}


def test_anonymize_redacts_list_valued_sensitive_attributes():
    anonymized = ExternalPayloadAnonymizer().anonymize({"attributes": {"assetIds": ["cp-99", "cp-100"]}})

    values = anonymized["attributes"]["assetIds"]
    serialized = json.dumps(anonymized, sort_keys=True)
    assert all(value.startswith("<asset-") for value in values)
    assert "cp-99" not in serialized
    assert "cp-100" not in serialized


def test_for_alert_evidence_preregisters_nested_identifiers_before_summaries():
    alert = Alert(
        alert_id="alert-1",
        kind=AlertKind.RULE_ALERT,
        timestamp=None,
        uc="UC5",
        priority="high",
    )
    item = EvidenceItem(
        evidence_id="ev-1",
        evidence_type="rule-trace",
        ref="ref-1",
        summary="Nested asset nested-7 was observed",
        attributes={"details": {"asset_id": "nested-7"}},
    )
    evidence = EvidenceBundle(items=(item,), related_alert_ids=())

    anonymizer = ExternalPayloadAnonymizer.for_alert_evidence(alert, evidence)
    anonymized = anonymizer.anonymize({"evidence": [item.as_dict()]})

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "nested-7" not in serialized
    assert anonymized["evidence"][0]["summary"].startswith("Nested asset <asset-")
    assert anonymized["evidence"][0]["attributes"]["details"]["asset_id"].startswith("<asset-")


def test_anonymize_normalizes_timestamp_key_forms_and_string_values():
    anonymized = ExternalPayloadAnonymizer(time_base=1700000004.0).anonymize(
        {
            "eventTimestamp": 1700000005.0,
            "event_timestamp": "1700000006.25",
            "isoTimestamp": "2023-11-14T22:13:26.100Z",
            "meta.utime": "1700000007.5",
            "unparseableTimestamp": "not a timestamp",
        }
    )

    assert anonymized["eventTimestamp"] == pytest.approx(1.0)
    assert anonymized["event_timestamp"] == pytest.approx(2.25)
    assert anonymized["isoTimestamp"] == pytest.approx(2.1)
    assert anonymized["meta.utime"] == pytest.approx(3.5)
    assert anonymized["unparseableTimestamp"].startswith("<timestamp-")
    assert "not a timestamp" not in json.dumps(anonymized)


def test_anonymize_contextual_window_and_embedded_iso_timestamps():
    payload = {
        "window": {"start": "2023-11-14T22:13:20Z", "end": "2023-11-14T22:13:30Z"},
        "free": "seen at 2023-11-14T22:13:20Z",
    }

    anonymized = ExternalPayloadAnonymizer(time_base=1700000000.0).anonymize(payload)

    assert anonymized["window"]["start"] == pytest.approx(0.0)
    assert anonymized["window"]["end"] == pytest.approx(10.0)
    assert anonymized["free"] == "seen at 0.0"
    assert "2023-11-14T22:13" not in json.dumps(anonymized, sort_keys=True)

    tokenized = ExternalPayloadAnonymizer().anonymize(payload)
    start_token = tokenized["window"]["start"]
    assert start_token.startswith("<timestamp-")
    assert tokenized["window"]["end"].startswith("<timestamp-")
    assert tokenized["free"] == f"seen at {start_token}"
    assert "2023-11-14T22:13" not in json.dumps(tokenized, sort_keys=True)

    contextual = ExternalPayloadAnonymizer().anonymize(
        {"timeWindow": {"start": 8, "end": 12}, "ordinary": {"start": 8, "end": 12}}
    )
    assert contextual["timeWindow"]["start"].startswith("<timestamp-")
    assert contextual["timeWindow"]["end"].startswith("<timestamp-")
    assert contextual["ordinary"] == {"start": 8, "end": 12}


def test_anonymize_time_key_forms_and_plausible_epoch_values_without_matching_small_integers():
    anonymized = ExternalPayloadAnonymizer(time_base=1700000000.0).anonymize(
        {
            "first_seen": "2023-11-14T22:13:21Z",
            "lastSeen": "2023-11-14T22:13:22Z",
            "windowStart": 1700000003,
            "windowEnd": "1700000004.5",
            "compactIsoScalar": "20231114T221325.500Z",
            "arbitraryEpoch": 1700000005,
            "epochMillis": 1700000006000,
            "ordinaryCount": 42,
            "ordinaryText": "42",
            "implausiblyLarge": 17000000001,
            "note": "seen at 1700000007.5; count 42",
        }
    )

    assert anonymized["first_seen"] == pytest.approx(1.0)
    assert anonymized["lastSeen"] == pytest.approx(2.0)
    assert anonymized["windowStart"] == pytest.approx(3.0)
    assert anonymized["windowEnd"] == pytest.approx(4.5)
    assert anonymized["compactIsoScalar"] == pytest.approx(5.5)
    assert anonymized["arbitraryEpoch"] == pytest.approx(5.0)
    assert anonymized["epochMillis"] == pytest.approx(6.0)
    assert anonymized["ordinaryCount"] == 42
    assert anonymized["ordinaryText"] == "42"
    assert anonymized["implausiblyLarge"] == 17000000001
    assert anonymized["note"] == "seen at 7.5; count 42"


def test_anonymize_pseudonymizes_identifier_children_beneath_sensitive_parents():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "asset": {"id": "bay-7", "metrics": {"rate": 42}},
            "device": {"identifier": "device-9"},
            "session": {"id": "sess-3"},
            "location": {"value": "rack-2"},
            "identity": {"name": "operator-workstation"},
            "ordinary": {"id": "ev-1", "name": "evidence label"},
        }
    )

    assert anonymized["asset"]["id"].startswith("<asset-")
    assert anonymized["device"]["identifier"].startswith("<asset-")
    assert anonymized["session"]["id"].startswith("<session-")
    assert anonymized["location"]["value"].startswith("<location-")
    assert anonymized["identity"]["name"].startswith("<identity-")
    assert anonymized["asset"]["metrics"]["rate"] == 42
    assert anonymized["ordinary"] == {"id": "ev-1", "name": "evidence label"}
    serialized = json.dumps(anonymized, sort_keys=True)
    for sensitive in ("bay-7", "device-9", "sess-3", "rack-2", "operator-workstation"):
        assert sensitive not in serialized


def test_for_alert_evidence_preregisters_sensitive_parent_children_before_summaries():
    alert = Alert(
        alert_id="alert-1",
        kind=AlertKind.RULE_ALERT,
        timestamp=None,
        uc="UC5",
        priority="high",
    )
    item = EvidenceItem(
        evidence_id="ev-1",
        evidence_type="indicator",
        ref="ref-1",
        summary="bay-7 used sess-3",
        attributes={"asset": {"id": "bay-7"}, "session": {"details": {"id": "sess-3"}}},
    )
    evidence = EvidenceBundle(items=(item,), related_alert_ids=())

    anonymizer = ExternalPayloadAnonymizer.for_alert_evidence(alert, evidence)
    anonymized = anonymizer.anonymize({"evidence": [item.as_dict()]})

    result = anonymized["evidence"][0]
    assert result["attributes"]["asset"]["id"].startswith("<asset-")
    assert result["attributes"]["session"]["details"]["id"].startswith("<session-")
    assert "<asset-" in result["summary"]
    assert "<session-" in result["summary"]
    assert "bay-7" not in json.dumps(anonymized)
    assert "sess-3" not in json.dumps(anonymized)


def test_anonymize_tokenizes_identifier_keys_but_keeps_protocol_field_keys_readable():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "attributes": {
                "10.0.0.11": 5,
                "sessions.10.0.0.11": 3,
                "evil-backend.example.test": "x",
                "ip.src": "10.0.0.11",
                "websocket.path": "/cp/websocket",
                "tcp.src_port": 9000,
            }
        }
    )

    keys = list(anonymized["attributes"])
    serialized = json.dumps(anonymized, sort_keys=True)
    assert "ip.src" in keys
    assert "websocket.path" in keys
    assert "tcp.src_port" in keys
    assert "10.0.0.11" not in keys
    assert "10.0.0.11" not in serialized
    assert "evil-backend.example.test" not in serialized
    assert any(key.startswith("<ip-") for key in keys)
    assert any(key.startswith("<host-") for key in keys)
    embedded = next(key for key in keys if key.startswith("sessions."))
    assert embedded.startswith("sessions.<ip-")
    assert "10.0.0.11" not in embedded
    # the key pseudonym for 10.0.0.11 is the same token used for its values
    assert anonymized["attributes"]["ip.src"] in keys


def test_for_alert_evidence_tokenizes_asset_identifying_keys():
    alert = Alert(
        alert_id="alert-1",
        kind=AlertKind.RULE_ALERT,
        timestamp=None,
        uc="UC5",
        priority="high",
        asset_id="charger-01",
    )
    item = EvidenceItem(
        evidence_id="ev-1",
        evidence_type="rule-trace",
        ref="ref-1",
        summary="per-asset session counts",
        attributes={"perAssetSessions": {"charger-01": 3}, "asset_id": "cp-99", "counts": {"cp-99": 7}},
    )
    evidence = EvidenceBundle(items=(item,), related_alert_ids=())

    anonymizer = ExternalPayloadAnonymizer.for_alert_evidence(alert, evidence)
    anonymized = anonymizer.anonymize({"evidence": [item.as_dict()]})

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "charger-01" not in serialized
    assert "cp-99" not in serialized
    attributes = anonymized["evidence"][0]["attributes"]
    assert list(attributes["perAssetSessions"]) == [anonymizer.register("asset", "charger-01")]
    assert list(attributes["counts"]) == [anonymizer.register("asset", "cp-99")]
    # benign structural keys stay readable
    assert "perAssetSessions" in attributes
    assert "asset_id" in attributes
    assert "counts" in attributes


def test_anonymize_redacts_timestamps_embedded_in_composite_keys_and_text():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "attributes": {
                "session.1700000000": 1,
                "session_1700000000": 2,
                "ts_2023-11-14T22:13:20Z": 3,
                "note": "at 1700000000; glued x2023-11-14T22:13:20Z and sess-1700000001 done",
                "count": 42,
                "ordinary": "counts 42 and 1700007 stay",
                "implausible": "x12345678901y stays",
            }
        }
    )

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "1700000000" not in serialized
    assert "2023-11-14" not in serialized
    assert "22:13:20" not in serialized
    keys = list(anonymized["attributes"])
    assert any(key.startswith("session.<timestamp-") for key in keys)
    assert any(key.startswith("session_<timestamp-") for key in keys)
    assert any(key.startswith("ts_<timestamp-") for key in keys)
    note = anonymized["attributes"]["note"]
    assert re.match(
        r"^at <timestamp-[0-9a-f]{8}-\d+>; glued x<timestamp-[0-9a-f]{8}-\d+> and sess-<timestamp-[0-9a-f]{8}-\d+> done$",
        note,
    )
    # ordinary small integers and implausibly large digit runs are not timestamps
    assert anonymized["attributes"]["count"] == 42
    assert anonymized["attributes"]["ordinary"] == "counts 42 and 1700007 stay"
    assert anonymized["attributes"]["implausible"] == "x12345678901y stays"
    # no parseable fragments survive inside longer digit runs
    fragmented = ExternalPayloadAnonymizer().anonymize({"note": "long 17000000001234567890 end"})
    assert fragmented["note"] == "long 17000000001234567890 end"


def test_anonymize_redacts_websocket_urls_as_single_tokens():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "attributes": {
                "endpoint": "ws://central.example.test:9000/ocpp/fake-cp-032",
                "note": "dial wss://central.example.test:9000/ocpp/fake-cp-032?session=sess-9 now",
            }
        }
    )

    serialized = json.dumps(anonymized, sort_keys=True)
    for sensitive in ("ws://", "wss://", "central.example.test", "ocpp", "fake-cp-032", "sess-9"):
        assert sensitive not in serialized
    assert re.fullmatch(r"<url-[0-9a-f]{8}-\d+>", anonymized["attributes"]["endpoint"])
    assert re.fullmatch(r"dial <url-[0-9a-f]{8}-\d+> now", anonymized["attributes"]["note"])


def test_anonymize_pseudonymizes_dynamic_keys_below_map_like_sensitive_parents():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "sessions": {"sess-9": {"start": 1}, "count": 2},
            "perAssetSessions": {"bay-7": 3},
            "asset": {"metrics": {"rate": 42}},
        }
    )

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "sess-9" not in serialized
    assert "bay-7" not in serialized
    session_keys = list(anonymized["sessions"])
    token_key = next(key for key in session_keys if key.startswith("<session-"))
    assert "count" in session_keys
    # structural field names below the identifier key and the parent keys stay readable
    assert list(anonymized["sessions"][token_key]) == ["start"]
    asset_keys = list(anonymized["perAssetSessions"])
    assert len(asset_keys) == 1
    assert asset_keys[0].startswith("<asset-")
    # singular parents are object-like: their field names are not identifier keys
    assert list(anonymized["asset"]) == ["metrics"]
    assert set(anonymized) == {"sessions", "perAssetSessions", "asset"}


def test_for_alert_evidence_registers_nested_map_keys_before_summaries():
    alert = Alert(
        alert_id="alert-1",
        kind=AlertKind.RULE_ALERT,
        timestamp=None,
        uc="UC5",
        priority="high",
    )
    item = EvidenceItem(
        evidence_id="ev-1",
        evidence_type="rule-trace",
        ref="ref-1",
        summary="sess-9 opened the flow",
        attributes={"sessions": {"sess-9": {"start": 1}}},
    )
    evidence = EvidenceBundle(items=(item,), related_alert_ids=())

    anonymizer = ExternalPayloadAnonymizer.for_alert_evidence(alert, evidence)
    anonymized = anonymizer.anonymize({"evidence": [item.as_dict()]})

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "sess-9" not in serialized
    assert anonymized["evidence"][0]["summary"].startswith("<session-")
    session_keys = list(anonymized["evidence"][0]["attributes"]["sessions"])
    assert any(key.startswith("<session-") for key in session_keys)


def test_registered_distinctive_identifiers_are_replaced_inside_composites():
    anonymizer = ExternalPayloadAnonymizer()
    token = anonymizer.register("asset", "charger-01")
    short_token = anonymizer.register("asset", "cp-7")

    anonymized = anonymizer.anonymize(
        {
            "attributes": {
                "charger-01_sessions": 3,
                "backup_charger-01": 4,
                "cp-7_extra": 5,
                "note": "see charger-01_extra and xcharger-01 here",
            }
        }
    )

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "charger-01" not in serialized
    keys = list(anonymized["attributes"])
    assert f"{token}_sessions" in keys
    assert f"backup_{token}" in keys
    # underscores are composite separators: they must not protect even short
    # registered identifiers inside composite keys
    assert f"{short_token}_extra" in keys
    assert "cp-7_extra" not in keys
    note = anonymized["attributes"]["note"]
    assert note == f"see {token}_extra and x{token} here"
    assert anonymizer.restore(note) == "see charger-01_extra and xcharger-01 here"


def test_anonymize_keeps_fixture_protocol_key_labels_readable():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {"attributes": {"ethernet.src": "aa:bb:cc:dd:ee:ff", "icmp.type": 8, "type.evil-example.test": "x"}}
    )

    keys = list(anonymized["attributes"])
    serialized = json.dumps(anonymized, sort_keys=True)
    assert "ethernet.src" in keys
    assert "icmp.type" in keys
    assert "type.evil-example.test" not in keys
    assert "evil-example" not in serialized


def test_registered_values_use_one_bounded_pass_without_corrupting_tokens_or_words():
    anonymizer = ExternalPayloadAnonymizer()
    stix_id = "bundle--914668fc-4392-4933-a45f-08e54ddea3be"
    stix_token = anonymizer.register("identifier", stix_id)
    short_token = anonymizer.register("ref", "r")
    anonymizer.register("ref", "e")
    numeric_token = anonymizer.register("asset", "7")
    overlapping_token = anonymizer.register("asset", "cp-7")
    text = f"{stix_id} therefore r 7 cp-7 1700007"

    anonymized = anonymizer.anonymize_text(text)

    assert stix_token in anonymized
    assert "therefore" in anonymized
    assert "1700007" in anonymized
    assert f" {short_token} " in anonymized
    assert f" {numeric_token} " in anonymized
    assert f" {overlapping_token} " in anonymized
    assert anonymizer.restore(anonymized) == text


def test_anonymize_pseudonymizes_scalar_and_list_values_under_contextual_keys():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "sessions": ["sess-1", "sess-2"],
            "assets": "bay-7",
            "users": ["operator-1"],
            "entity": "entity-x1",
            "account": "acct-1",
            "equipment": "eq-1",
            "sessionId": "sess-9",
            "transaction": 12345678,
        }
    )

    serialized = json.dumps(anonymized, sort_keys=True)
    for sensitive in (
        "sess-1",
        "sess-2",
        "bay-7",
        "operator-1",
        "entity-x1",
        "acct-1",
        "eq-1",
        "sess-9",
        "12345678",
    ):
        assert sensitive not in serialized
    assert all(value.startswith("<session-") for value in anonymized["sessions"])
    assert anonymized["assets"].startswith("<asset-")
    assert anonymized["users"][0].startswith("<user-")
    assert anonymized["entity"].startswith("<identity-")
    assert anonymized["account"].startswith("<user-")
    assert anonymized["equipment"].startswith("<asset-")
    assert anonymized["sessionId"].startswith("<session-")
    assert anonymized["transaction"].startswith("<session-")
    # the contextual key names themselves stay readable
    assert set(anonymized) == {
        "sessions",
        "assets",
        "users",
        "entity",
        "account",
        "equipment",
        "sessionId",
        "transaction",
    }


def test_anonymize_keeps_aspect_scalars_and_unrelated_structural_fields_readable():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "transactionCount": 5,
            "session_count": 3,
            "asset": {"id": "bay-7", "metrics": {"rate": 42}},
            "session": {"details": {"status": "rejected"}},
            "ordinary": {"id": "ev-1", "name": "evidence label"},
        }
    )

    assert anonymized["transactionCount"] == 5
    assert anonymized["session_count"] == 3
    assert anonymized["asset"]["id"].startswith("<asset-")
    assert anonymized["asset"]["metrics"]["rate"] == 42
    assert anonymized["session"]["details"]["status"] == "rejected"
    assert anonymized["ordinary"] == {"id": "ev-1", "name": "evidence label"}


def test_for_alert_evidence_registers_flat_contextual_values_before_summaries():
    alert = Alert(
        alert_id="alert-1",
        kind=AlertKind.RULE_ALERT,
        timestamp=None,
        uc="UC5",
        priority="high",
    )
    item = EvidenceItem(
        evidence_id="ev-1",
        evidence_type="rule-trace",
        ref="ref-1",
        summary="sess-1 opened for operator-1",
        attributes={"sessions": ["sess-1"], "users": ["operator-1"]},
    )
    evidence = EvidenceBundle(items=(item,), related_alert_ids=())

    anonymizer = ExternalPayloadAnonymizer.for_alert_evidence(alert, evidence)
    anonymized = anonymizer.anonymize({"evidence": [item.as_dict()]})

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "sess-1" not in serialized
    assert "operator-1" not in serialized
    result = anonymized["evidence"][0]
    assert result["summary"].startswith("<session-")
    assert "<user-" in result["summary"]
    assert result["attributes"]["sessions"][0].startswith("<session-")
    assert result["attributes"]["users"][0].startswith("<user-")


def test_anonymize_pseudonymizes_numeric_dynamic_keys_below_map_like_parents():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "sessions": {"42": {"start": 1}, "1700000000": {"start": 2}, "count": 3},
            "transactions": {"7": 1},
        }
    )

    serialized = json.dumps(anonymized, sort_keys=True)
    session_keys = list(anonymized["sessions"])
    # a numeric session key is a dynamic identifier, not an ordinal
    assert "42" not in session_keys
    assert any(key.startswith("<session-") for key in session_keys)
    # the plausible epoch-shaped key stays timestamp-handled instead
    assert any(key.startswith("<timestamp-") for key in session_keys)
    assert "1700000000" not in serialized
    # structural keys stay readable even below sensitive map parents
    assert "count" in session_keys
    transaction_keys = list(anonymized["transactions"])
    assert transaction_keys != ["7"]
    assert all(key.startswith("<session-") for key in transaction_keys)

    # numeric keys outside sensitive map contexts are not dynamic identifiers
    ordinary = ExternalPayloadAnonymizer().anonymize({"ordinary": {"42": 1}})
    assert list(ordinary["ordinary"]) == ["42"]

    # with a time base the epoch-shaped key becomes a relative offset, never a bare epoch
    rebased = ExternalPayloadAnonymizer(time_base=1699999900.0).anonymize(
        {"sessions": {"1700000000": 1, "42": 2}}
    )
    rebased_keys = list(rebased["sessions"])
    assert "100.0" in rebased_keys
    assert not any(key.startswith("<timestamp-") for key in rebased_keys)
    assert any(key.startswith("<session-") for key in rebased_keys)


def test_for_alert_evidence_registers_numeric_map_keys_before_summaries():
    alert = Alert(
        alert_id="alert-1",
        kind=AlertKind.RULE_ALERT,
        timestamp=None,
        uc="UC5",
        priority="high",
    )
    item = EvidenceItem(
        evidence_id="ev-1",
        evidence_type="rule-trace",
        ref="ref-1",
        summary="transaction 42424242 spiked",
        attributes={"transactions": {"42424242": {"count": 3}}},
    )
    evidence = EvidenceBundle(items=(item,), related_alert_ids=())

    anonymizer = ExternalPayloadAnonymizer.for_alert_evidence(alert, evidence)
    anonymized = anonymizer.anonymize({"evidence": [item.as_dict()]})

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "42424242" not in serialized
    assert anonymized["evidence"][0]["summary"].startswith("transaction <session-")


def test_registered_short_identifiers_are_replaced_in_exact_serialized_payload():
    anonymizer = ExternalPayloadAnonymizer()
    anonymizer.register("asset", "cp-99")

    anonymized = anonymizer.anonymize(
        {
            "attributes": {
                "cp-99_sessions": {"count": 3},
                "backupcp-99": 4,
                "note": "cp-99_extra xcp-99 done",
            }
        }
    )

    asset_token = anonymizer.register("asset", "cp-99")
    expected = {
        "attributes": {
            f"{asset_token}_sessions": {"count": 3},
            f"backup{asset_token}": 4,
            # free text keeps the alphanumeric safeguard: xcp-99 is a different word
            "note": f"{asset_token}_extra xcp-99 done",
        }
    }
    assert json.dumps(anonymized, sort_keys=True) == json.dumps(expected, sort_keys=True)
    # restoration is collision-safe even for the separator-bounded replacement
    assert anonymizer.restore(anonymized["attributes"]["note"]) == "cp-99_extra xcp-99 done"


def test_anonymize_classifies_ocpp_idtag_and_transactionid_variants():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "idTag": "TAG-xyz-1",
            "id_tag": "tag-snake",
            "OCPP_EXAMPLE.id_tag": "tag-dotted",
            "transactionId": 12345678,
            "transaction_id": "tx-snake",
            "OCPP_EXAMPLE.transaction_id": "tx-dotted",
            # generic id/tag keys and aspect fields are not sensitive
            "id": "ev-1",
            "tag": "vlan-3",
            "transactionCount": 5,
        }
    )

    serialized = json.dumps(anonymized, sort_keys=True)
    assert anonymized["idTag"].startswith("<user-")
    assert anonymized["id_tag"].startswith("<user-")
    assert anonymized["OCPP_EXAMPLE.id_tag"].startswith("<user-")
    assert anonymized["transactionId"].startswith("<session-")
    assert anonymized["transaction_id"].startswith("<session-")
    assert anonymized["OCPP_EXAMPLE.transaction_id"].startswith("<session-")
    for sensitive in ("TAG-xyz-1", "tag-snake", "tag-dotted", "12345678", "tx-snake", "tx-dotted"):
        assert sensitive not in serialized
    # generic keys stay readable and their values untouched
    assert anonymized["id"] == "ev-1"
    assert anonymized["tag"] == "vlan-3"
    assert anonymized["transactionCount"] == 5


def test_for_alert_evidence_registers_ocpp_identifiers_before_summaries():
    alert = Alert(
        alert_id="alert-1",
        kind=AlertKind.RULE_ALERT,
        timestamp=None,
        uc="UC5",
        priority="high",
    )
    item = EvidenceItem(
        evidence_id="ev-1",
        evidence_type="rule-trace",
        ref="ref-1",
        summary="TAG-xyz-1 started transaction 12345678",
        attributes={"OCPP_EXAMPLE.id_tag": "TAG-xyz-1", "transactionId": 12345678},
    )
    evidence = EvidenceBundle(items=(item,), related_alert_ids=())

    anonymizer = ExternalPayloadAnonymizer.for_alert_evidence(alert, evidence)
    anonymized = anonymizer.anonymize({"evidence": [item.as_dict()]})

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "TAG-xyz-1" not in serialized
    assert "12345678" not in serialized
    summary = anonymized["evidence"][0]["summary"]
    assert summary.startswith("<user-")
    assert "<session-" in summary


def test_anonymize_redacts_hyphenated_mac_addresses_in_text_keys_and_attributes():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "attributes": {
                "note": "aa-bb-cc-dd-ee-ff and aa:bb:cc:dd:ee:ff share a NIC",
                "aa-bb-cc-dd-ee-ff": 3,
                "peer": "next hop AA-BB-CC-DD-EE-FF detected",
            }
        }
    )

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "aa-bb-cc-dd-ee-ff" not in serialized
    assert "AA-BB-CC-DD-EE-FF" not in serialized
    assert "aa:bb:cc:dd:ee:ff" not in serialized
    keys = list(anonymized["attributes"])
    assert "aa-bb-cc-dd-ee-ff" not in keys
    assert any(key.startswith("<mac-") for key in keys)
    assert anonymized["attributes"]["note"].count("<mac-") == 2
    assert "<mac-" in anonymized["attributes"]["peer"]


def test_anonymize_pseudonymizes_plural_identifier_children_beneath_sensitive_parents():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "asset": {"ids": ["bay-1", "bay-2"], "metrics": {"rate": 42}},
            "session": {"identifiers": ["sess-x1"]},
            "user": {"names": ["operator-x1"]},
            "identity": {"values": ["idp-x1"]},
            "device": {"ids": "dev-x1"},
            "location": {"details": {"names": ["rack-x1"]}},
        }
    )

    serialized = json.dumps(anonymized, sort_keys=True)
    for sensitive in ("bay-1", "bay-2", "sess-x1", "operator-x1", "idp-x1", "dev-x1", "rack-x1"):
        assert sensitive not in serialized
    assert all(value.startswith("<asset-") for value in anonymized["asset"]["ids"])
    assert anonymized["session"]["identifiers"][0].startswith("<session-")
    assert anonymized["user"]["names"][0].startswith("<user-")
    assert anonymized["identity"]["values"][0].startswith("<identity-")
    assert anonymized["device"]["ids"].startswith("<asset-")
    # deep nesting keeps the active context
    assert anonymized["location"]["details"]["names"][0].startswith("<location-")
    # unrelated structural fields stay readable
    assert anonymized["asset"]["metrics"]["rate"] == 42
    # the plural child keys themselves are benign field names and stay readable
    assert list(anonymized["asset"]) == ["ids", "metrics"]


def test_anonymize_keeps_plural_identifier_keys_readable_without_sensitive_context():
    anonymized = ExternalPayloadAnonymizer().anonymize(
        {
            "ordinary": {"ids": ["ev-1"], "names": ["label-x1"]},
            "metrics": {"values": [1, 2]},
        }
    )

    assert anonymized["ordinary"] == {"ids": ["ev-1"], "names": ["label-x1"]}
    assert anonymized["metrics"] == {"values": [1, 2]}


def test_for_alert_evidence_registers_plural_identifier_children_before_summaries():
    alert = Alert(
        alert_id="alert-1",
        kind=AlertKind.RULE_ALERT,
        timestamp=None,
        uc="UC5",
        priority="high",
    )
    item = EvidenceItem(
        evidence_id="ev-1",
        evidence_type="rule-trace",
        ref="ref-1",
        summary="bay-1 reused sess-x1",
        attributes={"asset": {"ids": ["bay-1"]}, "session": {"details": {"identifiers": ["sess-x1"]}}},
    )
    evidence = EvidenceBundle(items=(item,), related_alert_ids=())

    anonymizer = ExternalPayloadAnonymizer.for_alert_evidence(alert, evidence)
    anonymized = anonymizer.anonymize({"evidence": [item.as_dict()]})

    serialized = json.dumps(anonymized, sort_keys=True)
    assert "bay-1" not in serialized
    assert "sess-x1" not in serialized
    result = anonymized["evidence"][0]
    assert result["summary"].startswith("<asset-")
    assert "<session-" in result["summary"]
    assert result["attributes"]["asset"]["ids"][0].startswith("<asset-")
    assert result["attributes"]["session"]["details"]["identifiers"][0].startswith("<session-")
