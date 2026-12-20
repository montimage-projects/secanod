"""Unit checks for the integration-owned synthetic capture generator.

The generator is the fixture that feeds mmt-probe; its timeline must satisfy
the Engine warm-up contract (secanod-llm-engine #55): at least three complete
canonical 10-second baseline windows for one shared entity, a positive-deviation
burst window, and watermark-advancing trailing evidence after it.
"""

from __future__ import annotations

import importlib.util
import math
import struct
from pathlib import Path

import pytest

CLIENT_IP = bytes([10, 0, 0, 10])
SERVER_IP = bytes([192, 0, 2, 1])
BASE_EPOCH = 1_700_000_000
WINDOW_SECONDS = 10
FIN, RST = 0x01, 0x04


@pytest.fixture(scope="module")
def generator():
    path = Path(__file__).parents[1] / "capture-generator" / "generate_pcap.py"
    spec = importlib.util.spec_from_file_location("capture_generator", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read_pcap(path: Path) -> list[dict]:
    data = path.read_bytes()
    magic, _, _, _, _, _, _ = struct.unpack("<IHHIIII", data[:24])
    assert magic == 0xA1B2C3D4
    frames: list[dict] = []
    offset = 24
    while offset < len(data):
        ts_sec, ts_usec, incl_len, _ = struct.unpack("<IIII", data[offset : offset + 16])
        frame = data[offset + 16 : offset + 16 + incl_len]
        offset += 16 + incl_len
        frames.append(
            {
                "time": ts_sec + ts_usec / 1_000_000,
                "window": ts_sec // WINDOW_SECONDS,
                "src": frame[26:30],
                "dst": frame[30:34],
                "sport": struct.unpack(">H", frame[34:36])[0],
                "dport": struct.unpack(">H", frame[36:38])[0],
                "flags": frame[47],
            }
        )
    return frames


def test_generated_capture_is_deterministic_and_synthetic(generator, tmp_path) -> None:
    first, second = tmp_path / "a.pcap", tmp_path / "b.pcap"
    generator.build(str(first))
    generator.build(str(second))
    assert first.read_bytes() == second.read_bytes()
    frames = _read_pcap(first)
    assert frames
    assert {frame["src"] for frame in frames} <= {CLIENT_IP, SERVER_IP}
    assert {frame["dst"] for frame in frames} <= {CLIENT_IP, SERVER_IP}


def test_capture_lays_out_the_warmup_contract(generator, tmp_path) -> None:
    # Contract under test (secanod-llm-engine detection/history.py #55):
    # at least MIN_BASELINE_WINDOWS = 3 learned canonical 10-second windows per
    # (uc, entity_ip) and signal before evidence can be emitted; the burst
    # window needs a positive z >= 3 deviation on packet/byte/event counts; a
    # window is complete only once the event-time watermark passes its end, so
    # evidence must follow the burst window.
    capture = tmp_path / "capture.pcap"
    generator.build(str(capture))
    frames = _read_pcap(capture)

    counts: dict[int, int] = {}
    for frame in frames:
        counts[frame["window"]] = counts.get(frame["window"], 0) + 1
    base_window = BASE_EPOCH // WINDOW_SECONDS
    assert sorted(counts) == [base_window + index for index in range(6)]

    # One shared client entity sources client traffic in every window.
    client_counts: dict[int, int] = {}
    for frame in frames:
        if frame["src"] == CLIENT_IP:
            client_counts[frame["window"]] = client_counts.get(frame["window"], 0) + 1
    assert sorted(client_counts) == sorted(counts)

    burst_window = max(counts, key=lambda window: (counts[window], window))
    baseline = [counts[window] for window in counts if window < burst_window]
    assert len(baseline) >= 3, "the burst needs at least three baseline windows ahead of it"
    assert any(window > burst_window for window in counts), (
        "trailing evidence must follow the burst window to advance the watermark"
    )
    mean = sum(baseline) / len(baseline)
    scale = max(
        math.sqrt(sum((value - mean) ** 2 for value in baseline) / len(baseline)),
        0.1 * mean,
        1.0,
    )
    assert (counts[burst_window] - mean) / scale >= 3.0, (
        "the burst window must be a positive z >= 3 deviation from baseline"
    )
    assert all(count / mean <= 1.5 for count in baseline), (
        "baseline windows must stay low/stable relative to the burst"
    )

    # Every session is explicitly closed so its report emits at session end.
    session_flags: dict[int, int] = {}
    for frame in frames:
        port = frame["sport"] if frame["src"] == CLIENT_IP else frame["dport"]
        session_flags.setdefault(port, 0)
        session_flags[port] |= frame["flags"]
    assert len(session_flags) == 6
    assert all(flags & FIN and flags & RST for flags in session_flags.values())
