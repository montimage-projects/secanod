from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from secanod_xai import cli
from secanod_xai.intake import load_inputs
from secanod_xai.ratings import (
    RATING_EXPORT_FIELDS,
    RatingError,
    collect_rating,
    export_ratings,
    read_ratings,
)
from secanod_xai.validation import ContractValidationError

FIXTURES = Path("tests/fixtures")


def _report_file(tmp_path, service):
    alert = load_inputs([FIXTURES / "d1" / "a3"], default_uc="UC5")[0]
    report = service.process_alert(alert)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path, report


def test_collect_rating_persists_the_operator_workflow_fields(tmp_path, service):
    report_path, report = _report_file(tmp_path, service)
    store = tmp_path / "ratings.jsonl"
    comment = 'clear, "quoted" é <b>feedback</b>'

    record, duplicate = collect_rating(
        report_path,
        store,
        operator_id=" operator-é ",
        rating="sufficient",
        comment=comment,
    )

    assert duplicate is False
    assert record["reportId"] == report["payload"]["reportId"]
    assert record["alertRef"] == report["payload"]["alertRef"]
    assert record["uc"] == "UC5"
    assert record["operatorId"] == "operator-é"
    assert record["rating"] == "sufficient"
    assert record["comment"] == comment
    assert record["ratingId"].startswith("rating--")
    assert read_ratings(store) == [record]


def test_collect_rating_is_idempotent_for_exact_retries(tmp_path, service):
    report_path, _ = _report_file(tmp_path, service)
    store = tmp_path / "ratings.jsonl"
    arguments = {
        "operator_id": "operator-1",
        "rating": "not-sufficient",
        "comment": "cause is unclear",
    }

    first, first_duplicate = collect_rating(report_path, store, **arguments)
    second, second_duplicate = collect_rating(report_path, store, **arguments)

    assert first_duplicate is False
    assert second_duplicate is True
    assert second["ratingId"] == first["ratingId"]
    assert len(read_ratings(store)) == 1


@pytest.mark.parametrize(
    ("operator_id", "rating", "comment", "message"),
    [
        ("", "sufficient", "", "operator id must be a non-empty string"),
        ("operator-1", "useful", "", "rating must be not-sufficient or sufficient"),
        ("operator-1", "sufficient", 7, "comment must be a string"),
    ],
)
def test_collect_rating_rejects_invalid_input(tmp_path, service, operator_id, rating, comment, message):
    report_path, _ = _report_file(tmp_path, service)
    with pytest.raises(RatingError, match=message):
        collect_rating(report_path, tmp_path / "ratings.jsonl", operator_id, rating, comment)


def test_load_report_rejects_invalid_json(tmp_path):
    report_path = tmp_path / "report.json"
    report_path.write_text("not json", encoding="utf-8")
    with pytest.raises(RatingError, match="report file is not valid JSON"):
        collect_rating(report_path, tmp_path / "ratings.jsonl", "operator-1", "sufficient")


def test_load_report_rejects_json_that_is_not_an_xai_report(tmp_path):
    report_path = tmp_path / "report.json"
    report_path.write_text("{}\n", encoding="utf-8")
    with pytest.raises(ContractValidationError, match="xai-report-o3.schema.json validation failed"):
        collect_rating(report_path, tmp_path / "ratings.jsonl", "operator-1", "sufficient")


def test_read_ratings_rejects_a_malformed_store_row(tmp_path):
    store = tmp_path / "ratings.jsonl"
    store.write_text('{"ratingId":"rating--x"}\n', encoding="utf-8")
    with pytest.raises(RatingError, match="line 1 is missing fields"):
        read_ratings(store)


def test_missing_store_is_an_actionable_export_error(tmp_path):
    with pytest.raises(RatingError, match="submit a rating first"):
        export_ratings(tmp_path / "missing.jsonl", tmp_path / "ratings.csv")


def test_export_ratings_refuses_to_replace_its_store(tmp_path, service):
    report_path, _ = _report_file(tmp_path, service)
    store = tmp_path / "ratings.jsonl"
    collect_rating(report_path, store, "operator-1", "sufficient")
    before = store.read_text(encoding="utf-8")

    with pytest.raises(RatingError, match="must be different from the rating store"):
        export_ratings(store, store)

    assert store.read_text(encoding="utf-8") == before


def test_export_ratings_writes_csv_and_json(tmp_path, service):
    report_path, _ = _report_file(tmp_path, service)
    store = tmp_path / "ratings.jsonl"
    first, _ = collect_rating(report_path, store, "operator-1", "sufficient", 'acts on "asset" é')
    second, _ = collect_rating(report_path, store, "operator-2", "not-sufficient", "needs more evidence")

    csv_count = export_ratings(store, tmp_path / "ratings.csv", "csv")
    json_count = export_ratings(store, tmp_path / "ratings.json", "json")

    assert (csv_count, json_count) == (2, 2)
    with (tmp_path / "ratings.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0].keys() == dict.fromkeys(RATING_EXPORT_FIELDS).keys()
    assert [row["ratingId"] for row in rows] == [first["ratingId"], second["ratingId"]]
    assert rows[0]["comment"] == 'acts on "asset" é'
    exported = json.loads((tmp_path / "ratings.json").read_text(encoding="utf-8"))
    assert exported["count"] == 2
    assert [row["rating"] for row in exported["ratings"]] == ["sufficient", "not-sufficient"]


def test_cli_rate_and_export_ratings_complete_the_workflow(tmp_path, service, capsys):
    report_path, report = _report_file(tmp_path, service)
    store = tmp_path / "ratings.jsonl"
    export_path = tmp_path / "ratings.csv"

    rate_rc = cli.main(
        [
            "rate",
            str(report_path),
            "--operator-id",
            "operator-1",
            "--rating",
            "sufficient",
            "--comment",
            "ready to act",
            "--store",
            str(store),
        ]
    )
    export_rc = cli.main(["export-ratings", "--store", str(store), "--out", str(export_path)])

    out = capsys.readouterr().out
    assert rate_rc == 0
    assert export_rc == 0
    assert "collected rating rating--" in out
    assert f"for {report['payload']['reportId']}" in out
    assert "exported 1 ratings" in out
    assert "ready to act" in export_path.read_text(encoding="utf-8")


def test_cli_rating_errors_return_2_with_error_prefix(tmp_path, capsys):
    rc = cli.main(
        [
            "rate",
            str(tmp_path / "missing-report.json"),
            "--operator-id",
            "operator-1",
            "--rating",
            "sufficient",
            "--store",
            str(tmp_path / "ratings.jsonl"),
        ]
    )
    assert rc == 2
    assert capsys.readouterr().err.startswith("secanod-xai: error:")


def test_rate_and_export_help_are_available(capsys):
    for command in ("rate", "export-ratings"):
        with pytest.raises(SystemExit) as exc:
            cli.main([command, "--help"])
        assert exc.value.code == 0
        assert "--store" in capsys.readouterr().out
