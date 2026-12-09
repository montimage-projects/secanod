"""Runtime JSON-schema validation helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import FormatChecker, validators

ROOT = Path(__file__).resolve().parents[2]
PACKAGE_SCHEMAS = Path(__file__).resolve().parent / "schemas"


def load_schema(name: str, schema_dir: str | Path | None = None) -> dict[str, Any]:
    if schema_dir:
        directory = Path(schema_dir)
    elif PACKAGE_SCHEMAS.is_dir():
        directory = PACKAGE_SCHEMAS
    else:
        directory = ROOT / "schemas"
    with (directory / name).open(encoding="utf-8") as handle:
        return json.load(handle)


def validate_message(
    message: dict[str, Any], schema_name: str, schema_dir: str | Path | None = None
) -> None:
    schema = load_schema(schema_name, schema_dir)
    validator_class = validators.validator_for(schema)
    validator_class(schema, format_checker=FormatChecker()).validate(message)
