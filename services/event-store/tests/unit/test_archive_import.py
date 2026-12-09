import json
import tarfile
import zipfile

import pytest

from secanod_event_store import archive_import
from secanod_event_store.archive_import import (
    ArchiveImportError,
    alert_from_security_row,
    import_archive,
    iter_security_rows,
    parse_csv_security_line,
    security_row_to_stix,
)

ROOT = archive_import.Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures/archives/mmt-security.csv"


class RecordingStore:
    def __init__(self):
        self.alerts = {}

    def insert_alert_if_absent(self, alert):
        if alert.stix_id in self.alerts:
            return False
        self.alerts[alert.stix_id] = alert
        return True


def fixture_rows():
    return list(iter_security_rows(FIXTURE))


def test_csv_security_line_preserves_unquoted_history_json_and_embedded_commas():
    line = FIXTURE.read_text(encoding="utf-8").splitlines()[0]
    row = parse_csv_security_line(line)
    assert row is not None
    assert row[2] == "/data/input/public-test.pcap"
    assert row[8]["event_2"]["attributes"][0][1] == "HTTP/1.1 200 OK..Date: Mon, 08 Jun 2015"


def test_security_row_converts_to_parseable_deterministic_stix_alert():
    row, _origin = fixture_rows()[0]
    bundle = security_row_to_stix(row, priority="high")
    assert security_row_to_stix(row, priority="high")["id"] == bundle["id"]
    assert bundle["id"].startswith("bundle--")
    attack = next(obj for obj in bundle["objects"] if obj["type"] == "x-attack-type")
    assert attack["external_references"][0]["external_id"] == "69"
    assert attack["extensions"]["x-attack-type-ext"]["priority"] == "high"

    alert = alert_from_security_row(row, uc="UC1", data_class="internal", priority="high")
    assert alert.stix_id == bundle["id"]
    assert alert.rule_id == "69"
    assert alert.priority == "high"
    assert alert.src == "192.0.2.10"
    assert alert.dst == "192.0.2.200"
    assert alert.timestamp.isoformat() == "2015-06-08T08:08:38.966254+00:00"


def test_ipv6_alias_attributes_produce_searchable_endpoints():
    row, _origin = fixture_rows()[0]
    row = list(row)
    event = row[8]["event_1"]
    row[8] = {
        "event_1": {
            "timestamp": event["timestamp"],
            "counter": event["counter"],
            "attributes": [["ipv6.src", "2001:db8::10"], ["ipv6.dst", "2001:db8::200"]],
        }
    }

    alert = alert_from_security_row(row, "UC1", "internal", "medium")
    assert alert.src == "2001:db8::10"
    assert alert.dst == "2001:db8::200"
    ipv6_values = {obj.get("value") for obj in alert.bundle["objects"] if obj.get("type") == "ipv6-addr"}
    assert ipv6_values == {"2001:db8::10", "2001:db8::200"}


def test_empty_description_is_valid_and_uses_live_stix_fallback_attack_name():
    row, _origin = fixture_rows()[0]
    row = list(row)
    row[7] = ""

    bundle = security_row_to_stix(row)
    attack = next(obj for obj in bundle["objects"] if obj["type"] == "x-attack-type")
    observed = next(obj for obj in bundle["objects"] if obj["type"] == "observed-data")
    assert attack["name"] == "mmt-security rule 69"
    assert observed["extensions"]["x-observed-data-ext"]["description"] == ""
    assert alert_from_security_row(row, "UC1", "internal", "medium").rule_id == "69"


def test_protocol_specific_src_ip_attributes_are_endpoint_fallbacks():
    row, _origin = fixture_rows()[0]
    row = list(row)
    event = row[8]["event_1"]
    row[8] = {
        "event_1": {
            "timestamp": event["timestamp"],
            "counter": event["counter"],
            "attributes": [
                ["ocpp_data.src_ip", "192.0.2.60"],
                ["cicflow_data.Dst_IP", "198.51.100.60"],
            ],
        }
    }

    alert = alert_from_security_row(row, "UC1", "internal", "medium")
    assert alert.src == "192.0.2.60"
    assert alert.dst == "198.51.100.60"
    ipv4_values = [obj.get("value") for obj in alert.bundle["objects"] if obj.get("type") == "ipv4-addr"]
    assert ipv4_values[:2] == ["192.0.2.60", "198.51.100.60"]


def test_ip_attributes_take_precedence_over_protocol_specific_fallbacks():
    row, _origin = fixture_rows()[0]
    row = list(row)
    event = row[8]["event_1"]
    row[8] = {
        "event_1": {
            "timestamp": event["timestamp"],
            "counter": event["counter"],
            "attributes": [
                ["ocpp_data.src_ip", "198.51.100.61"],
                ["ip.src", "192.0.2.61"],
                ["cicflow_data.Dst_IP", "198.51.100.62"],
                ["ip.dst", "192.0.2.62"],
            ],
        }
    }

    alert = alert_from_security_row(row, "UC1", "internal", "medium")
    assert alert.src == "192.0.2.61"
    assert alert.dst == "192.0.2.62"


def test_arp_addresses_are_represented_and_entity_searchable():
    row, _origin = fixture_rows()[0]
    row = list(row)
    event = row[8]["event_1"]
    row[8] = {
        "event_1": {
            "timestamp": event["timestamp"],
            "counter": event["counter"],
            "attributes": [
                ["arp.ar_sip", "192.0.2.70"],
                ["arp.ar_tip", "198.51.100.70"],
                ["arp.ar_sha", "7A:8F:D9:4A:4C:4C"],
                ["arp.ar_tha", "9e-0f-77-4e-b5-80"],
            ],
        }
    }

    alert = alert_from_security_row(row, "UC1", "internal", "medium")
    assert alert.src == "192.0.2.70"
    assert alert.dst == "198.51.100.70"
    ipv4_values = [obj.get("value") for obj in alert.bundle["objects"] if obj.get("type") == "ipv4-addr"]
    mac_values = {obj.get("value") for obj in alert.bundle["objects"] if obj.get("type") == "mac-addr"}
    assert ipv4_values[:2] == ["192.0.2.70", "198.51.100.70"]
    assert mac_values == {"7a:8f:d9:4a:4c:4c", "9e:0f:77:4e:b5:80"}


def test_deterministic_id_uses_original_noncontiguous_event_suffixes():
    row, _origin = fixture_rows()[0]
    first_event = row[8]["event_1"]
    second_event = row[8]["event_2"]
    contiguous = list(row)
    contiguous[8] = {"event_1": first_event, "event_2": second_event}
    sparse = list(row)
    sparse[8] = {"event_2": first_event, "event_10": second_event}

    assert security_row_to_stix(contiguous)["id"] != security_row_to_stix(sparse)["id"]


def test_extended_json_counters_are_unwrapped_for_deterministic_ids():
    row, _origin = fixture_rows()[0]
    event = dict(row[8]["event_1"])
    event["attributes"] = []

    def bundle_id_with_counter(counter):
        keyed_event = dict(event)
        keyed_event["counter"] = counter
        keyed_row = list(row)
        keyed_row[8] = {"event_1": keyed_event}
        return security_row_to_stix(keyed_row)["id"]

    assert bundle_id_with_counter({"$numberInt": "259"}) == bundle_id_with_counter(259)
    assert bundle_id_with_counter({"$numberLong": "259"}) == bundle_id_with_counter(259)
    assert bundle_id_with_counter({"$numberInt": "260"}) != bundle_id_with_counter({"$numberInt": "259"})


def test_import_csv_file_is_idempotent_at_store_boundary():
    store = RecordingStore()
    first = import_archive(FIXTURE, store, uc="UC1", data_class="internal", priority="medium")
    second = import_archive(FIXTURE, store, uc="UC1", data_class="internal", priority="medium")
    assert first.rows == 2 and first.imported == 2 and first.duplicates == 0
    assert second.rows == 2 and second.imported == 0 and second.duplicates == 2
    assert len(store.alerts) == 2


def test_import_directory_zip_and_tar_archives(tmp_path):
    directory = tmp_path / "campaign"
    directory.mkdir()
    (directory / "nested").mkdir()
    (directory / "nested/report.csv").write_text(FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
    assert import_archive(directory, RecordingStore(), "UC1", "internal").imported == 2

    zip_path = tmp_path / "campaign.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.write(FIXTURE, "reports/report.csv")
    assert import_archive(zip_path, RecordingStore(), "UC1", "internal").imported == 2

    tar_path = tmp_path / "campaign.tar.gz"
    with tarfile.open(tar_path, "w:gz") as archive:
        archive.add(FIXTURE, arcname="reports/report.csv")
    assert import_archive(tar_path, RecordingStore(), "UC1", "internal").imported == 2


def test_mongoexport_numeric_keyed_security_documents_are_accepted(tmp_path):
    row, _origin = fixture_rows()[0]
    document = {str(index): value for index, value in enumerate(row)}
    document["3"] = int(float(row[3]) * 1000)
    export = tmp_path / "security.json"
    export.write_text(json.dumps(document) + "\n", encoding="utf-8")

    rows = list(iter_security_rows(export))
    assert len(rows) == 1
    alert = alert_from_security_row(rows[0][0], "UC1", "internal", "medium")
    assert alert.timestamp.isoformat() == "2015-06-08T08:08:38.966000+00:00"
    assert alert.rule_id == "69"


def test_extended_json_and_json_array_exports_are_accepted(tmp_path):
    row, _origin = fixture_rows()[0]
    document = {str(index): value for index, value in enumerate(row)}
    document["1"] = {"$numberLong": str(row[1])}
    export = tmp_path / "alerts.json"
    export.write_text(json.dumps([document]), encoding="utf-8")
    assert import_archive(export, RecordingStore(), "UC1", "internal").imported == 1


def test_operator_api_data_wrapper_accepts_row_arrays_and_numeric_documents(tmp_path):
    rows = fixture_rows()
    document = {str(index): value for index, value in enumerate(rows[1][0])}
    export = tmp_path / "operator-export.json"
    export.write_text(json.dumps({"data": [rows[0][0], document], "now": 1760000000000}), encoding="utf-8")

    stats = import_archive(export, RecordingStore(), "UC1", "internal")
    assert stats.rows == 2
    assert stats.imported == 2


def test_multi_line_jsonl_row_array_records_are_accepted(tmp_path):
    rows = fixture_rows()
    export = tmp_path / "security-rows.jsonl"
    export.write_text("".join(json.dumps(row) + "\n" for row, _origin in rows), encoding="utf-8")

    stats = import_archive(export, RecordingStore(), "UC1", "internal")
    assert stats.rows == 2
    assert stats.imported == 2
    assert stats.invalid == 0


def test_pretty_printed_numeric_keyed_security_document_is_accepted(tmp_path):
    row, _origin = fixture_rows()[0]
    document = {str(index): value for index, value in enumerate(row)}
    export = tmp_path / "pretty-security.json"
    export.write_text(json.dumps(document, indent=2), encoding="utf-8")

    assert import_archive(export, RecordingStore(), "UC1", "internal").imported == 1


def test_pretty_printed_operator_api_data_wrapper_is_accepted(tmp_path):
    row, _origin = fixture_rows()[0]
    export = tmp_path / "pretty-operator-export.json"
    export.write_text(json.dumps({"data": [row], "now": 1760000000000}, indent=2), encoding="utf-8")

    assert import_archive(export, RecordingStore(), "UC1", "internal").imported == 1


@pytest.mark.parametrize("column", [2, 4, 5, 6, 7])
def test_numeric_keyed_rows_missing_required_columns_are_invalid(tmp_path, column):
    row, _origin = fixture_rows()[0]
    document = {str(index): value for index, value in enumerate(row)}
    del document[str(column)]
    export = tmp_path / "missing-column.json"
    export.write_text(json.dumps(document), encoding="utf-8")
    store = RecordingStore()

    stats = import_archive(export, store, "UC1", "internal")
    assert stats.rows == 1
    assert stats.imported == 0
    assert stats.invalid == 1
    assert store.alerts == {}


def test_numeric_zero_rule_id_remains_valid():
    row, _origin = fixture_rows()[0]
    row = list(row)
    row[4] = 0

    alert = alert_from_security_row(row, "UC1", "internal", "medium")
    assert alert.rule_id == "0"


def test_import_rejects_input_without_security_rows(tmp_path):
    empty = tmp_path / "empty.csv"
    empty.write_text("100,3,other,1\n", encoding="utf-8")
    with pytest.raises(ArchiveImportError, match="no mmt-operator security alerts"):
        import_archive(empty, RecordingStore(), "UC1", "internal")


def test_cli_imports_and_reports_counts(monkeypatch, capsys):
    class CliStore(RecordingStore):
        def init_schema(self):
            self.schema_ready = True

        def close(self):
            self.closed = True

    store = CliStore()
    monkeypatch.setattr("secanod_event_store.api.make_store", lambda settings: store)
    monkeypatch.setattr(
        "sys.argv",
        [
            "secanod-event-store-import",
            str(FIXTURE),
            "--priority",
            "high",
            "--data-class",
            "internal",
        ],
    )
    archive_import.main()
    output = capsys.readouterr().out
    assert "imported 2 historic alerts" in output
    assert len(store.alerts) == 2
    assert all(alert.priority == "high" for alert in store.alerts.values())
