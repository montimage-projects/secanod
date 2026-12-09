from __future__ import annotations

import json
from functools import cache
from typing import Any

from jsonschema import Draft202012Validator

from .resources import schema_dir


class ContractValidationError(ValueError):
    pass


@cache
def load_schema(name: str, directory: str | None = None) -> dict[str, Any]:
    base = schema_dir() if directory is None else schema_dir({"XAI_SCHEMA_DIR": directory})
    path = base / name
    return json.loads(path.read_text(encoding="utf-8"))


@cache
def validator_for(name: str, directory: str | None = None) -> Draft202012Validator:
    schema = load_schema(name, directory)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_contract(document: dict[str, Any], schema_name: str, directory: str | None = None) -> None:
    validator = validator_for(schema_name, directory)
    errors = sorted(validator.iter_errors(document), key=lambda error: list(error.path))
    if errors:
        first = errors[0]
        path = ".".join(str(part) for part in first.path) or "<root>"
        raise ContractValidationError(f"{schema_name} validation failed at {path}: {first.message}")
