import json

from secanod_api_gateway.stubs.secaisoar import normalize_stix_alert
from tests.conftest import compact_fixture, load_fixture


def test_secaisoar_contract_stub_preserves_priority_and_ids():
    raw = compact_fixture().decode("utf-8")
    bundle = load_fixture()
    record = normalize_stix_alert(bundle, raw)
    source = record["_source"]
    assert source["data"]["stix_bundle_id"] == bundle["id"]
    assert source["data"]["priority"] == "high"
    assert source["rule"]["id"] == "20"
    assert source["data"]["srcip"] == "192.168.21.225"
    assert record["_raw"] == raw
    assert bundle["id"].split("--", 1)[1] in record["_id"]


def test_normalization_is_replay_safe():
    raw = compact_fixture().decode("utf-8")
    bundle = json.loads(raw)
    assert normalize_stix_alert(bundle, raw)["_id"] == normalize_stix_alert(bundle, raw)["_id"]
