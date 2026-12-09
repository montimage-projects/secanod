#!/usr/bin/env python3
"""High-signal secret scan for tracked or explicitly passed text files."""

import re
import subprocess
import sys
from pathlib import Path

PATTERNS = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "secret-like assignment",
        re.compile(r"(?i)\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"\s]{16,}['\"]"),
    ),
]

SKIP_DIRS = {".git", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__"}


def candidate_files(args: list[str]) -> list[Path]:
    if args:
        return [Path(arg) for arg in args]
    try:
        output = subprocess.check_output(
            ["git", "ls-files", "-co", "--exclude-standard"], text=True, stderr=subprocess.DEVNULL
        )
        return [Path(line) for line in output.splitlines() if line]
    except (subprocess.CalledProcessError, FileNotFoundError):
        return [path for path in Path(".").rglob("*") if path.is_file()]


def is_text(path: Path) -> bool:
    if any(part in SKIP_DIRS for part in path.parts):
        return False
    try:
        chunk = path.read_bytes()[:2048]
    except OSError:
        return False
    return b"\0" not in chunk


def main() -> int:
    findings = []
    for path in candidate_files(sys.argv[1:]):
        if not path.is_file() or not is_text(path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            for name, pattern in PATTERNS:
                if pattern.search(line):
                    findings.append(f"{path}:{line_number}: {name}")
    if findings:
        print("possible secrets found:")
        print("\n".join(findings))
        return 1
    print("secret scan passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
