"""Read mmt-probe JSON-lines security reports for harness evidence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def security_reports(directory: str | Path) -> list[list[Any]]:
    """Read mmt-probe JSON-lines report files and return report-id-10 rows."""

    rows: list[list[Any]] = []
    root = Path(directory)
    for path in sorted(item for item in root.glob("*") if item.is_file()):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        for line in lines:
            text = line.strip()
            if not text.startswith("["):
                continue
            try:
                row = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(row, list) and len(row) >= 9 and row[0] == 10:
                rows.append(row)
    return rows


def rule_ids(rows: list[list[Any]]) -> list[str]:
    """Return the mmt-security rule ids in report rows, in row order."""

    return [str(row[4]) for row in rows]
