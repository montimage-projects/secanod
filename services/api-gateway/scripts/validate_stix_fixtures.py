#!/usr/bin/env python3
"""Validate all committed STIX fixture bundles with the OASIS validator."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from stix2validator import ValidationOptions, validate_instance

VALID_PRIORITIES = {"critical", "high", "medium", "low"}


def validate_file(path: Path) -> list[str]:
    errors = []
    bundle = json.loads(path.read_text(encoding="utf-8"))
    result = validate_instance(bundle, ValidationOptions(version="2.1"))
    if not result.is_valid:
        errors.extend(str(error) for error in result.errors)
    attack = next((obj for obj in bundle.get("objects", []) if obj.get("type") == "x-attack-type"), {})
    priority = ((attack.get("extensions") or {}).get("x-attack-type-ext") or {}).get("priority")
    if priority not in VALID_PRIORITIES:
        errors.append(f"x-attack-type-ext.priority is missing or invalid: {priority!r}")
    return errors


def main() -> int:
    root = Path("fixtures/stix/d1")
    files = sorted(root.glob("*.json"))
    if not files:
        print(f"no fixture bundles in {root}", file=sys.stderr)
        return 1
    failed = False
    for path in files:
        errors = validate_file(path)
        if errors:
            failed = True
            print(f"{path}: INVALID")
            for error in errors:
                print(f"  - {error}")
        else:
            print(f"{path}: valid")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
