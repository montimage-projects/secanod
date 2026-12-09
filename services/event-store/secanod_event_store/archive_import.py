"""Import mmt-operator v1.7.8 security-alert exports into the Event Store."""

import argparse
import ipaddress
import json
import tarfile
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

from .contracts import parse_alert_message
from .models import AlertRecord

SECURITY_FORMAT = 10
STIX_NAMESPACE = UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
PRIORITIES = {"critical", "high", "medium", "low"}
TEXT_SUFFIXES = {".csv", ".json", ".jsonl"}
ARCHIVE_SUFFIXES = {".zip", ".tar", ".tgz", ".tbz2", ".txz"}


class ArchiveImportError(ValueError):
    """An archive or export cannot be read as an mmt-operator alert export."""


@dataclass
class ImportStats:
    files: int = 0
    rows: int = 0
    imported: int = 0
    duplicates: int = 0
    invalid: int = 0

    def add(self, other: "ImportStats") -> None:
        self.files += other.files
        self.rows += other.rows
        self.imported += other.imported
        self.duplicates += other.duplicates
        self.invalid += other.invalid


def _uuid5_as_v4(namespace: UUID, name: str) -> UUID:
    value = bytearray(uuid5(namespace, name).bytes)
    value[6] = (value[6] & 0x0F) | 0x40
    return UUID(bytes=bytes(value))


def _iso(timestamp_us: int, milliseconds: bool = False) -> str:
    dt = datetime.fromtimestamp(timestamp_us / 1_000_000, tz=UTC)
    if not milliseconds:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _sco_id(object_type: str, value: str) -> str:
    return f"{object_type}--{uuid5(STIX_NAMESPACE, json.dumps({'value': value}, separators=(',', ':')))}"


def _json_value(value: Any) -> Any:
    """Unwrap the BSON extended-JSON scalar forms mongoexport commonly emits."""
    if isinstance(value, dict) and len(value) == 1:
        if "$numberLong" in value:
            return int(value["$numberLong"])
        if "$numberInt" in value:
            return int(value["$numberInt"])
        if "$numberDouble" in value:
            return float(value["$numberDouble"])
        if "$date" in value:
            inner = value["$date"]
            if isinstance(inner, dict) and "$numberLong" in inner:
                return int(inner["$numberLong"])
            return inner
    return value


def _row_from_object(document: dict[str, Any]) -> list[Any] | None:
    numeric: dict[int, Any] = {}
    for key, value in document.items():
        if key == "_id":
            continue
        try:
            index = int(key)
        except (TypeError, ValueError):
            return None
        numeric[index] = _json_value(value)
    try:
        report_format = int(float(numeric.get(0)))
    except (TypeError, ValueError):
        return None
    if report_format != SECURITY_FORMAT:
        return None
    return [numeric.get(index) for index in range(max(numeric) + 1)]


def _history_and_count(text: str) -> tuple[dict[str, Any], Any]:
    text = text.strip()
    count = None
    if "}" in text:
        end = text.rfind("}")
        tail = text[end + 1 :].strip()
        if tail.startswith(",") and tail[1:].strip().isdigit():
            count = int(tail[1:].strip())
            text = text[: end + 1]
    try:
        history = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ArchiveImportError("security row history is not valid JSON") from exc
    if not isinstance(history, dict):
        raise ArchiveImportError("security row history must be an object")
    return history, count


def parse_csv_security_line(line: str) -> list[Any] | None:
    """Parse one mmt-probe/mmt-operator CSV line, returning only report type 10.

    The v1.7.8 report writer emits the history JSON object without CSV quoting,
    so the first eight columns are parsed as CSV and the remaining text is
    rejoined before being decoded as JSON.
    """
    if not line.strip() or not line.lstrip().startswith(f"{SECURITY_FORMAT},"):
        return None
    fields: list[str] = []
    field: list[str] = []
    quoted = False
    index = 0
    rest = ""
    while index < len(line):
        char = line[index]
        if char == '"':
            if quoted and index + 1 < len(line) and line[index + 1] == '"':
                field.append('"')
                index += 1
            else:
                quoted = not quoted
        elif char == "," and not quoted:
            fields.append("".join(field))
            field = []
            if len(fields) == 8:
                rest = line[index + 1 :]
                break
        else:
            field.append(char)
        index += 1
    if len(fields) != 8 or not rest:
        raise ArchiveImportError("security row has fewer than 9 columns")
    row: list[Any] = fields
    history, count = _history_and_count(rest)
    row.append(history)
    if count is not None:
        row.append(count)
    return row


def _is_security_row_array(value: Any) -> bool:
    if not isinstance(value, list) or not value:
        return False
    try:
        return int(float(_json_value(value[0]))) == SECURITY_FORMAT
    except (TypeError, ValueError):
        return False


def _json_documents(text: str) -> list[Any]:
    """Decode one JSON document or concatenated JSON/JSONL documents."""
    try:
        return [json.loads(text)]
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        documents = []
        index = 0
        while index < len(text):
            while index < len(text) and text[index].isspace():
                index += 1
            if index == len(text):
                break
            document, end = decoder.raw_decode(text, index)
            documents.append(document)
            index = end
        return documents


def _records_from_json_text(text: str) -> Iterator[list[Any]]:
    stripped = text.strip()
    if not stripped:
        return
    documents: list[Any] = []
    for parsed in _json_documents(stripped):
        if isinstance(parsed, list) and not _is_security_row_array(parsed):
            documents.extend(parsed)
        else:
            documents.append(parsed)
    for document in documents:
        if isinstance(document, list):
            if _is_security_row_array(document):
                yield document
            continue
        if not isinstance(document, dict):
            continue
        for key in ("security", "alerts", "items", "data"):
            if isinstance(document.get(key), list):
                for item in document[key]:
                    if isinstance(item, list):
                        row = item
                    elif isinstance(item, dict):
                        row = _row_from_object(item)
                    else:
                        row = None
                    if row is not None:
                        yield row
                break
        else:
            row = _row_from_object(document)
            if row is not None:
                yield row


def _rows_from_text(name: str, text: str) -> Iterator[tuple[list[Any], str]]:
    suffix = Path(name).suffix.lower()
    if suffix == ".csv":
        for line_number, line in enumerate(text.splitlines(), start=1):
            row = parse_csv_security_line(line)
            if row is not None:
                yield row, f"{name}:{line_number}"
    elif suffix in {".json", ".jsonl"}:
        try:
            rows = list(_records_from_json_text(text))
        except json.JSONDecodeError as exc:
            raise ArchiveImportError(f"{name} is not valid JSON/JSONL: {exc}") from exc
        for index, row in enumerate(rows, start=1):
            yield row, f"{name}:json:{index}"


def _member_texts(path: Path) -> Iterator[tuple[str, str]]:
    if path.is_dir():
        files = sorted(
            item for item in path.rglob("*") if item.is_file() and item.suffix.lower() in TEXT_SUFFIXES
        )
        for item in files:
            yield str(item.relative_to(path)), item.read_text(encoding="utf-8")
        return
    lower = path.name.lower()
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if not info.is_dir() and Path(info.filename).suffix.lower() in TEXT_SUFFIXES:
                    yield info.filename, archive.read(info).decode("utf-8")
        return
    tar_suffixes = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
    if lower.endswith(tar_suffixes) or tarfile.is_tarfile(path):
        with tarfile.open(path) as archive:
            for member in archive.getmembers():
                if member.isfile() and Path(member.name).suffix.lower() in TEXT_SUFFIXES:
                    extracted = archive.extractfile(member)
                    if extracted is not None:
                        yield member.name, extracted.read().decode("utf-8")
        return
    if path.suffix.lower() in TEXT_SUFFIXES:
        yield path.name, path.read_text(encoding="utf-8")


def iter_security_rows(path: str | Path) -> Iterator[tuple[list[Any], str]]:
    """Yield `(row, origin)` for security alerts in a file, directory, zip or tar archive."""
    root = Path(path)
    if not root.exists():
        raise ArchiveImportError(f"archive path does not exist: {root}")
    for name, text in _member_texts(root):
        yield from _rows_from_text(name, text)


def _int_timestamp_us(value: Any) -> int:
    value = _json_value(value)
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ArchiveImportError("security row timestamp is not numeric") from exc
    # mmt CSV uses seconds; the operator stores milliseconds in MongoDB.
    seconds = number / 1000 if number >= 100_000_000_000 else number
    return int(seconds * 1_000_000)


def _event_items(history: dict[str, Any], timestamp_us: int) -> list[tuple[int, int, int, dict[str, Any]]]:
    events = []

    def event_index(key: str) -> int:
        suffix = key.split("_", 1)[1]
        return int(suffix) if suffix.isdigit() else 0

    event_keys = sorted((key for key in history if key.startswith("event_")), key=event_index)
    for key in event_keys:
        value = history[key]
        if not isinstance(value, dict):
            continue
        number = event_index(key)
        event_us = _int_timestamp_us(value.get("timestamp", timestamp_us / 1_000_000))
        try:
            counter = int(_json_value(value.get("counter", 0)))
        except (TypeError, ValueError):
            counter = 0
        events.append((number, event_us, counter, value))
    if not events:
        events.append((1, timestamp_us, 0, {"attributes": []}))
    return events


def _attribute_values(
    events: list[tuple[int, int, int, dict[str, Any]]],
) -> Iterator[tuple[str, str]]:
    for _number, _event_us, _counter, event in events:
        attributes = event.get("attributes")
        if not isinstance(attributes, list):
            continue
        for item in attributes:
            if not isinstance(item, list) or len(item) != 2:
                continue
            name = item[0]
            value = _json_value(item[1])
            if isinstance(name, str) and isinstance(value, str):
                yield name, value


def _endpoint_role(name: str) -> str | None:
    proto, separator, attribute = name.partition(".")
    if not separator:
        return None
    if proto in {"ip", "ipv6"}:
        if attribute == "src":
            return "src"
        if attribute == "dst":
            return "dst"
    attribute = attribute.lower()
    if attribute == "src_ip":
        return "src_app"
    if attribute == "dst_ip":
        return "dst_app"
    return None


def _canonical_ip(value: str) -> tuple[str, str, bool] | None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    object_type = "ipv4-addr" if address.version == 4 else "ipv6-addr"
    return object_type, str(address), address.is_unspecified


def _canonical_mac(value: str) -> str | None:
    if len(value) != 17:
        return None
    parts = value.replace("-", ":").split(":")
    if len(parts) != 6 or any(len(part) != 2 for part in parts):
        return None
    try:
        octets = [int(part, 16) for part in parts]
    except ValueError:
        return None
    if all(octet == 0xFF for octet in octets) or all(octet == 0 for octet in octets):
        return None
    return ":".join(f"{octet:02x}" for octet in octets)


def _first_endpoint(
    events: list[tuple[int, int, int, dict[str, Any]]], primary_role: str, fallback_role: str
) -> tuple[str, str] | None:
    for role in (primary_role, fallback_role):
        for name, value in _attribute_values(events):
            if _endpoint_role(name) != role:
                continue
            parts = _canonical_ip(value)
            if parts is not None:
                return parts[0], parts[1]
    return None


def _trace_address(name: str, value: str) -> tuple[str, str] | None:
    lower_name = name.lower()
    if _endpoint_role(name) is not None or lower_name in {"arp.ar_sip", "arp.ar_tip"}:
        parts = _canonical_ip(value)
        if parts is not None and not parts[2]:
            return parts[0], parts[1]
    if lower_name in {"arp.ar_sha", "arp.ar_tha", "ethernet.src", "ethernet.dst"}:
        mac = _canonical_mac(value)
        if mac is not None:
            return "mac-addr", mac
    return None


def _collect_addresses(
    events: list[tuple[int, int, int, dict[str, Any]]],
) -> tuple[str | None, str | None, list[tuple[str, str]]]:
    src_parts = _first_endpoint(events, "src", "src_app")
    dst_parts = _first_endpoint(events, "dst", "dst_app")
    addresses: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(parts: tuple[str, str] | None) -> None:
        if parts is None or parts in seen or len(addresses) >= 16:
            return
        seen.add(parts)
        addresses.append(parts)

    add(src_parts)
    add(dst_parts)
    for name, value in _attribute_values(events):
        add(_trace_address(name, value))
    src = src_parts[1] if src_parts is not None else None
    dst = dst_parts[1] if dst_parts is not None else None
    return src, dst, addresses


def security_row_to_stix(row: list[Any], priority: str = "medium") -> dict[str, Any]:
    """Convert one v1.7.8 security row to the documented deterministic STIX shape."""
    try:
        report_format = int(float(row[0])) if len(row) else 0
    except (TypeError, ValueError):
        report_format = 0
    if len(row) < 9 or report_format != SECURITY_FORMAT:
        raise ArchiveImportError("not an mmt-operator security alert row")
    if priority not in PRIORITIES:
        raise ArchiveImportError(f"priority must be one of {', '.join(sorted(PRIORITIES))}")
    if any(row[index] is None for index in (2, 4, 5, 6, 7)):
        raise ArchiveImportError("security row has empty required columns")
    try:
        probe = int(row[1])
        input_source = str(row[2])
        rule_id = str(int(row[4])) if isinstance(row[4], int | float) else str(row[4])
        verdict = str(row[5])
        rule_type = str(row[6])
        description = str(row[7])
    except (TypeError, ValueError) as exc:
        raise ArchiveImportError("security row has invalid required columns") from exc
    if not rule_id or not verdict or not rule_type:
        raise ArchiveImportError("security row has empty required columns")
    history = row[8]
    if isinstance(history, str):
        history, _count = _history_and_count(history)
    if not isinstance(history, dict):
        raise ArchiveImportError("security row history must be an object")

    timestamp_us = _int_timestamp_us(row[3])
    seconds, micros = divmod(timestamp_us, 1_000_000)
    events = _event_items(history, timestamp_us)
    event_text = "".join(
        f"{number}:{event_us // 1_000_000}.{event_us % 1_000_000:06d}:{counter};"
        for number, event_us, counter, _event in events
    )
    alert_name = f"mmt-probe|{probe}|{seconds}.{micros:06d}|{rule_id}|{event_text}"
    alert_namespace = uuid5(STIX_NAMESPACE, alert_name)
    probe_namespace = uuid5(STIX_NAMESPACE, f"mmt-probe|{probe}|{input_source}")
    bundle_id = f"bundle--{_uuid5_as_v4(alert_namespace, 'bundle')}"
    observed_id = f"observed-data--{_uuid5_as_v4(alert_namespace, 'observed-data')}"
    attack_id = f"x-attack-type--{_uuid5_as_v4(alert_namespace, 'x-attack-type')}"
    identity_id = f"identity--{_uuid5_as_v4(probe_namespace, 'identity')}"
    created = _iso(timestamp_us, milliseconds=True)
    observed = _iso(timestamp_us)
    src, dst, addresses = _collect_addresses(events)
    address_scos = []
    for object_type, value in addresses:
        address_scos.append(
            {"type": object_type, "spec_version": "2.1", "id": _sco_id(object_type, value), "value": value}
        )
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": "1970-01-01T00:00:00.000Z",
            "modified": "1970-01-01T00:00:00.000Z",
            "name": f"MMT-Probe {probe}",
            "identity_class": "system",
            "extensions": {
                "x-probe-id-ext": {
                    "extension_type": "property-extension",
                    "probe-id": probe,
                    "input-source": input_source,
                }
            },
        },
        {
            "type": "observed-data",
            "spec_version": "2.1",
            "id": observed_id,
            "created": created,
            "modified": created,
            "first_observed": observed,
            "last_observed": observed,
            "number_observed": 1,
            "object_refs": [obj["id"] for obj in address_scos] + [attack_id],
            "created_by_ref": identity_id,
            "extensions": {
                "x-observed-data-ext": {"extension_type": "property-extension", "description": description}
            },
        },
        *address_scos,
        {
            "type": "x-attack-type",
            "id": attack_id,
            "name": description or f"mmt-security rule {rule_id}",
            "created": created,
            "modified": created,
            "extensions": {
                "x-attack-type-ext": {
                    "extension_type": "new-sdo",
                    "priority": priority,
                    "verdict": verdict,
                    "rule_type": rule_type,
                }
            },
            "external_references": [{"source_name": "mmt-security", "external_id": rule_id}],
        },
    ]
    if src or dst:
        objects.append(
            {
                "type": "x-mmt-session",
                "id": f"x-mmt-session--{bundle_id.split('--', 1)[1]}",
                "client": src,
                "server": dst,
            }
        )
    objects.append(
        {
            "type": "x-mmt-operator-export",
            "export_version": "1.7.8",
            "history": history,
            "verdict_count": row[9] if len(row) > 9 else None,
        }
    )
    return {"type": "bundle", "id": bundle_id, "objects": objects}


def alert_from_security_row(row: list[Any], uc: str, data_class: str, priority: str) -> AlertRecord:
    bundle = security_row_to_stix(row, priority=priority)
    return parse_alert_message(bundle, default_uc=uc, default_data_class=data_class)


def import_archive(
    path: str | Path, store: Any, uc: str, data_class: str, priority: str = "medium"
) -> ImportStats:
    stats = ImportStats()
    seen_files: set[str] = set()
    for row, origin in iter_security_rows(path):
        seen_files.add(origin.rsplit(":", 1)[0])
        stats.rows += 1
        try:
            alert = alert_from_security_row(row, uc=uc, data_class=data_class, priority=priority)
        except (ArchiveImportError, ValueError):
            stats.invalid += 1
            continue
        if store.insert_alert_if_absent(alert):
            stats.imported += 1
        else:
            stats.duplicates += 1
    stats.files = len(seen_files)
    if stats.rows == 0:
        raise ArchiveImportError(f"no mmt-operator security alerts found in {path}")
    return stats


def import_paths(
    paths: Iterable[str | Path], store: Any, uc: str, data_class: str, priority: str = "medium"
) -> ImportStats:
    total = ImportStats()
    for path in paths:
        total.add(import_archive(path, store, uc=uc, data_class=data_class, priority=priority))
    return total


def main() -> None:
    from .api import make_store
    from .config import Settings

    settings = Settings.from_env()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", nargs="+", help="CSV/JSON export file, directory, zip or tar archive")
    parser.add_argument("--questdb-url", default=settings.questdb_url)
    parser.add_argument("--schema-file", default=settings.schema_file)
    parser.add_argument("--uc", default=settings.uc)
    parser.add_argument(
        "--data-class", default=settings.data_class, choices=["public", "internal", "sensitive"]
    )
    parser.add_argument(
        "--priority",
        default="medium",
        choices=sorted(PRIORITIES),
        help="priority written on imported historic alerts",
    )
    args = parser.parse_args()

    settings = replace(settings, questdb_url=args.questdb_url, schema_file=args.schema_file)
    store = make_store(settings)
    try:
        store.init_schema()
        try:
            stats = import_paths(
                args.archives, store, uc=args.uc, data_class=args.data_class, priority=args.priority
            )
        except ArchiveImportError as exc:
            parser.exit(2, f"import failed: {exc}\n")
    finally:
        store.close()
    print(
        f"imported {stats.imported} historic alerts "
        f"({stats.duplicates} duplicates, {stats.invalid} invalid rows, "
        f"{stats.rows} rows from {stats.files} files)"
    )


if __name__ == "__main__":
    main()
