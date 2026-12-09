from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
from typing import Any

from .report import utc_now
from .validation import validate_contract

RATING_VALUES = frozenset({"sufficient", "not-sufficient"})
RATING_EXPORT_FIELDS = [
    "ratingId",
    "reportId",
    "alertRef",
    "uc",
    "operatorId",
    "rating",
    "comment",
    "createdAt",
]


class RatingError(ValueError):
    pass


def _required_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RatingError(f"{field} must be a non-empty string")
    return value.strip()


def _validate_rating(rating: Any) -> str:
    value = _required_text(rating, "rating")
    if value not in RATING_VALUES:
        allowed = " or ".join(sorted(RATING_VALUES))
        raise RatingError(f"rating must be {allowed}")
    return value


def load_report_reference(report_file: str | Path) -> dict[str, str]:
    path = Path(report_file)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RatingError(f"report file is not valid JSON: {path}") from exc
    validate_contract(document, "xai-report-o3.schema.json")
    payload = document["payload"]
    return {
        "reportId": payload["reportId"],
        "alertRef": payload["alertRef"],
        "uc": payload["uc"],
    }


def _rating_id(record: dict[str, str]) -> str:
    canonical = json.dumps(
        [record["reportId"], record["operatorId"], record["rating"], record["comment"]],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1 -- non-security deterministic id; usedforsecurity=False
    return f"rating--{hashlib.sha1(canonical.encode('utf-8'), usedforsecurity=False).hexdigest()}"


def collect_rating(
    report_file: str | Path,
    store_file: str | Path,
    operator_id: str,
    rating: str,
    comment: str = "",
) -> tuple[dict[str, str], bool]:
    reference = load_report_reference(report_file)
    if not isinstance(comment, str):
        raise RatingError("comment must be a string")
    record = {
        **reference,
        "operatorId": _required_text(operator_id, "operator id"),
        "rating": _validate_rating(rating),
        "comment": comment.strip(),
        "createdAt": utc_now(),
    }
    record["ratingId"] = _rating_id(record)

    store_path = Path(store_file)
    existing = read_ratings(store_path, missing_ok=True)
    for row in existing:
        if row["ratingId"] == record["ratingId"]:
            return row, True

    store_path.parent.mkdir(parents=True, exist_ok=True)
    with store_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    return record, False


def _validate_store_row(row: Any, line_number: int, store_path: Path) -> dict[str, str]:
    if not isinstance(row, dict):
        raise RatingError(f"rating store {store_path} line {line_number} is not an object")
    missing = [field for field in RATING_EXPORT_FIELDS if field not in row]
    if missing:
        raise RatingError(
            f"rating store {store_path} line {line_number} is missing fields: {', '.join(missing)}"
        )
    validated = {
        field: _required_text(row[field], f"rating store field {field}")
        for field in RATING_EXPORT_FIELDS
        if field != "comment"
    }
    if not isinstance(row["comment"], str):
        raise RatingError(f"rating store {store_path} line {line_number} comment is not a string")
    validated["comment"] = row["comment"]
    validated["rating"] = _validate_rating(validated["rating"])
    return validated


def read_ratings(store_file: str | Path, missing_ok: bool = False) -> list[dict[str, str]]:
    store_path = Path(store_file)
    if not store_path.exists():
        if missing_ok:
            return []
        raise RatingError(f"rating store not found: {store_path}; submit a rating first")
    rows = []
    with store_path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                decoded = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RatingError(f"rating store {store_path} line {line_number} is not valid JSON") from exc
            rows.append(_validate_store_row(decoded, line_number, store_path))
    return rows


def export_ratings(store_file: str | Path, output_file: str | Path, export_format: str = "csv") -> int:
    rows = read_ratings(store_file)
    output_path = Path(output_file)
    if output_path.resolve() == Path(store_file).resolve():
        raise RatingError("export output must be different from the rating store")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if export_format == "csv":
        with output_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=RATING_EXPORT_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
    elif export_format == "json":
        document = {"count": len(rows), "ratings": rows}
        output_path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    else:
        raise RatingError("export format must be csv or json")
    return len(rows)
