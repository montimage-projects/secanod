"""Write a synthetic native mmt-probe replay for the delivery-gate check.

Every value is made up (documentation and benchmarking address ranges). Stdlib
only, so it can be piped into `python -` inside the producer image:

    python - <work-dir> <report-count> < synthetic_native_reports.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPLAY_ID = "synthetic-gate-replay"


def report_line(index: int) -> str:
    """Alternate id-100 session reports and id-1000 ip-event reports."""
    timestamp = f"{1700000000 + index * 0.001:.6f}"
    if index % 2:
        return (
            f"100,3,synthetic-gate,{timestamp},1,0,192.0.2.20,192.0.2.20,"
            f"10,500,5,250,5,250,0,0,0,1,{timestamp},198.18.0.10,192.0.2.20,"
            "02:00:00:00:00:10,02:00:00:00:00:20,1,8080,40000"
        )
    return f"1000,3,synthetic-gate,{timestamp},ip-event,198.18.0.1,0,198.18.0.1,192.0.2.20"


def write_replay(work: Path, count: int) -> None:
    """Lay out what produce.py reads: reports, replay id and an empty stock dir."""
    reports = work / "probe" / REPLAY_ID
    reports.mkdir(parents=True, exist_ok=True)
    (work / "stock").mkdir(exist_ok=True)
    with (reports / "synthetic_0_data.csv").open("w", encoding="utf-8", newline="") as output:
        for index in range(count):
            output.write(report_line(index) + "\n")
    (work / "probe-events-replay-id").write_text(REPLAY_ID + "\n", encoding="utf-8")


if __name__ == "__main__":
    write_replay(Path(sys.argv[1]), int(sys.argv[2]))
