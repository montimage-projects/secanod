"""Build the documented feedback-labelled training extract as Parquet bytes."""

import io
import json
from datetime import timedelta
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .contracts import format_datetime, parse_datetime
from .models import AlertRecord, FeedbackRecord
from .storage import compact_json

PARQUET_MEDIA_TYPE = "application/vnd.apache.parquet"
EXPORT_FORMAT_VERSION = "secanod-training-v1"
CONTEXT_WINDOW_SECONDS = 300
CONTEXT_ROW_LIMIT = 100

TRAINING_SCHEMA = pa.schema(
    [
        pa.field("ts", pa.timestamp("us", tz="UTC"), nullable=False),
        pa.field("sample_id", pa.string(), nullable=False),
        pa.field("label", pa.string(), nullable=False),
        pa.field("dataset_version", pa.string(), nullable=False),
        pa.field("source", pa.string(), nullable=False),
        pa.field("uc", pa.string(), nullable=False),
        pa.field("data_class", pa.string(), nullable=False),
        pa.field("features", pa.string(), nullable=False),
        pa.field("prompt", pa.string(), nullable=False),
        pa.field("response", pa.string(), nullable=False),
    ]
)


def _entity_value(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value
    if isinstance(value, dict):
        for key in ("ip", "id", "host", "hostname", "value", "name"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate:
                return candidate
    if isinstance(value, list) and value:
        return _entity_value(value[0])
    return None


def _context_entity(feedback: FeedbackRecord, alert: AlertRecord | None) -> str | None:
    entity = _entity_value(feedback.payload.get("entity"))
    if entity:
        return entity
    if alert is not None:
        return alert.src or alert.dst
    return None


def _context_window(feedback: FeedbackRecord, alert: AlertRecord | None) -> tuple[Any, Any]:
    # Only false-negative feedback carries a contract-validated payload window; any window object
    # on a false-positive row is unvalidated extra data and must not be parsed here.
    if feedback.type == "false_negative":
        window = feedback.payload.get("window")
        if isinstance(window, dict) and window.get("start") and window.get("end"):
            return parse_datetime(window["start"], "feedback window start"), parse_datetime(
                window["end"], "feedback window end"
            )
    centre = alert.timestamp if alert is not None else feedback.timestamp
    delta = timedelta(seconds=CONTEXT_WINDOW_SECONDS)
    return centre - delta, centre + delta


def _dump(value: Any) -> Any:
    if value is None:
        return None
    return value.model_dump(by_alias=True, mode="json")


def _is_sensitive(record: Any) -> bool:
    return record is not None and record.data_class == "sensitive"


def build_training_samples(
    store: Any,
    feedback_items: list[FeedbackRecord],
    dataset_version: str,
) -> list[dict[str, Any]]:
    """Project feedback rows and their stored inference-time context into the training extract shape.

    Model input (features/prompt) carries only inference-time context — the linked alert, the
    entity, the context window and the overlapping detection/window snapshots — never the post-hoc
    feedback annotation, so the target label cannot leak into the prompt. Context rows tagged
    sensitive are excluded, and a sensitive linked alert contributes neither its endpoints nor its
    timestamp to the sample.
    """
    rows = []
    for feedback in sorted(feedback_items, key=lambda item: (item.timestamp, item.feedback_id)):
        alert = store.get_alert(feedback.alert_id) if feedback.alert_id else None
        if _is_sensitive(alert):
            alert = None
        entity = _context_entity(feedback, alert)
        start, end = _context_window(feedback, alert)
        if entity:
            detections = [
                item
                for item in store.search_detections(
                    entity, start, end, uc=feedback.uc, limit=CONTEXT_ROW_LIMIT
                )
                if not _is_sensitive(item)
            ]
            windows = [
                item
                for item in store.search_windows(entity, start, end, uc=feedback.uc, limit=CONTEXT_ROW_LIMIT)
                if not _is_sensitive(item)
            ]
        else:
            detections = []
            windows = []
        features = {
            "alert": _dump(alert),
            "contextWindow": {"start": format_datetime(start), "end": format_datetime(end)},
            "entity": entity,
            "detections": [_dump(item) for item in detections],
            "windows": [_dump(item) for item in windows],
        }
        feature_json = compact_json(features)
        response = compact_json({"label": feedback.type})
        prompt = (
            "Classify this secAnoD feedback-labelled event window. " f"Features: {feature_json}. Return JSON."
        )
        rows.append(
            {
                "ts": feedback.timestamp,
                "sample_id": f"feedback-{feedback.feedback_id}",
                "label": feedback.type,
                "dataset_version": dataset_version,
                "source": "feedback",
                "uc": feedback.uc,
                "data_class": feedback.data_class,
                "features": feature_json,
                "prompt": prompt,
                "response": response,
            }
        )
    return rows


def write_training_parquet(rows: list[dict[str, Any]], dataset_version: str) -> bytes:
    """Serialize rows to one Parquet file with deterministic column order and metadata."""
    metadata = {
        b"secanod.export.format": EXPORT_FORMAT_VERSION.encode(),
        b"secanod.dataset.version": dataset_version.encode(),
    }
    schema = TRAINING_SCHEMA.with_metadata(metadata)
    table = pa.Table.from_pylist(rows, schema=schema)
    output = io.BytesIO()
    pq.write_table(table, output, compression="snappy")
    return output.getvalue()


def read_training_rows(data: bytes) -> list[dict[str, Any]]:
    """Read an extract back into row dictionaries; used by tests and consumer checks."""
    table = pq.read_table(io.BytesIO(data))
    return table.to_pylist()


def engine_jsonl_lines(rows: list[dict[str, Any]]) -> list[str]:
    """Project extract rows into the prompt/response JSONL shape consumed by llm-finetune."""
    lines = []
    for row in rows:
        lines.append(
            json.dumps(
                {
                    "prompt": row["prompt"],
                    "response": row["response"],
                    "metadata": {
                        "sampleId": row["sample_id"],
                        "label": row["label"],
                        "datasetVersion": row["dataset_version"],
                        "source": row["source"],
                        "uc": row["uc"],
                    },
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
        )
    return lines
