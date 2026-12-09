#!/usr/bin/env python3
"""Validate the contract examples that ship with the repository."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import FormatChecker, validators

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
FIXTURES = ROOT / "tests" / "fixtures" / "contracts"


def load_json(path: Path) -> object:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def main() -> int:
    if not FIXTURES.is_dir():
        print(f"contract fixtures missing: {FIXTURES}", file=sys.stderr)
        return 1
    failures: list[str] = []
    for schema_path in sorted(SCHEMAS.glob("*.schema.json")):
        fixture_path = FIXTURES / schema_path.name.replace(".schema.json", ".valid.json")
        schema = load_json(schema_path)
        validator_class = validators.validator_for(schema)
        validator = validator_class(schema, format_checker=FormatChecker())
        if not fixture_path.exists():
            if schema_path.name.startswith(("o6-", "o7-")):
                continue
            failures.append(f"missing fixture for {schema_path.name}")
            continue
        errors = sorted(validator.iter_errors(load_json(fixture_path)), key=lambda e: e.path)
        failures.extend(f"{fixture_path}: {error.message}" for error in errors)
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("contract fixtures valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
