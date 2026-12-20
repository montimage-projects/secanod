#!/usr/bin/env python3
"""Generate a deterministic multi-window synthetic OCPP PCAP fixture.

The Engine evidence gate (secanod-llm-engine #55) only emits network evidence
after an entity's baseline holds at least 4 learned observations or 3 complete
canonical 10-second windows, and correlation needs independent ``network_event``
and ``network_flow`` evidence in the same entity window. A single-session
one-second capture can therefore never produce a detection.

This fixture uses only synthetic RFC1918/TEST-NET addresses and the documented
public OCPP-over-WebSocket heartbeat shape, but lays out several independent,
explicitly FIN/RST-closed TCP sessions across canonical 10-second windows:

- one shared client entity ``10.0.0.10`` talks to ``192.0.2.1:8080``;
- four low-volume benign sessions land in four distinct canonical windows
  (BASE+2, BASE+12, BASE+22, BASE+32) and learn the baseline;
- one heartbeat-flood burst session lands in a later canonical window
  (BASE+42) with multiplied packet/byte/ip-event counts (z >= 3) while
  preserving the heartbeat-flood shape rule 230 keys on;
- one small trailing benign session (BASE+52) advances the event-time
  watermark past the burst window end, proving that window complete.

All timestamps are fixed offsets from BASE_EPOCH so the capture is
deterministic and every session sits unambiguously inside one canonical
window.
"""

from __future__ import annotations

import argparse
import os
import struct

MAC_CLIENT = bytes.fromhex("020000000001")
MAC_SERVER = bytes.fromhex("020000000002")
CLIENT = bytes([10, 0, 0, 10])
SERVER = bytes([192, 0, 2, 1])
SERVER_PORT = 8080
SYN, FIN, ACK, PSH, RST = 0x02, 0x01, 0x10, 0x08, 0x04
MIN_FRAME = 60

BASE_EPOCH = 1_700_000_000
BASELINE_OFFSETS = (2.0, 12.0, 22.0, 32.0)
BURST_OFFSET = 42.0
TRAILING_OFFSET = 52.0
BURST_HEARTBEATS = 20


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def tcp_frame(
    src: bytes, dst: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, data: bytes
) -> bytes:
    header = struct.pack(
        ">HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0
    )
    pseudo = src + dst + struct.pack(">BBH", 0, 6, len(header) + len(data))
    segment = header[:16] + struct.pack(">H", checksum(pseudo + header + data)) + header[18:] + data
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 1, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:]
    mac_dst, mac_src = (MAC_SERVER, MAC_CLIENT) if dst == SERVER else (MAC_CLIENT, MAC_SERVER)
    frame = mac_dst + mac_src + b"\x08\x00" + ip + segment
    return frame + bytes(max(0, MIN_FRAME - len(frame)))


class Session:
    """One TCP session whose frames carry explicit relative send times."""

    def __init__(self, client_port: int) -> None:
        self.frames: list[tuple[float, bytes]] = []
        self.client_port = client_port
        self.client_seq = 1000 + client_port
        self.server_seq = 500000 + client_port

    def send(self, at: float, client: bool, data: bytes, flags: int) -> None:
        if client:
            frame = tcp_frame(
                CLIENT,
                SERVER,
                self.client_port,
                SERVER_PORT,
                self.client_seq,
                self.server_seq,
                flags,
                data,
            )
            self.client_seq += len(data) + (1 if flags & (SYN | FIN) else 0)
        else:
            frame = tcp_frame(
                SERVER,
                CLIENT,
                SERVER_PORT,
                self.client_port,
                self.server_seq,
                self.client_seq,
                flags,
                data,
            )
            self.server_seq += len(data) + (1 if flags & (SYN | FIN) else 0)
        self.frames.append((at, frame))

    def open(self, at: float) -> None:
        self.send(at, True, b"", SYN)
        self.send(at + 0.05, False, b"", SYN | ACK)
        self.send(at + 0.10, True, b"", ACK)

    def request_response(self, at: float, heartbeats: int) -> None:
        self.send(at, True, WEBSOCKET_REQUEST, PSH | ACK)
        self.send(at + 0.05, False, WEBSOCKET_RESPONSE, PSH | ACK)
        for index in range(heartbeats):
            payload = f'[2,"hb{index:08d}","Heartbeat",{{}}]'.encode()
            self.send(at + 0.10 + index * 0.05, True, websocket_text(payload, masked=True), PSH | ACK)

    def close(self, at: float) -> None:
        # Explicit FIN/RST closure makes the session report emit near the
        # session's own end time instead of only at capture EOF.
        self.send(at, True, b"", FIN | ACK)
        self.send(at + 0.05, False, b"", FIN | ACK)
        self.send(at + 0.10, True, b"", ACK)
        self.send(at + 0.15, False, b"", RST)


def websocket_text(payload: bytes, masked: bool) -> bytes:
    first = b"\x81"
    length = len(payload)
    if length < 126:
        header_len = bytes([length])
    elif length <= 0xFFFF:
        header_len = b"\x7e" + struct.pack(">H", length)
    else:
        header_len = b"\x7f" + struct.pack(">Q", length)
    if not masked:
        return first + header_len + payload
    key = b"\x37\xfa\x21\x3d"
    header = first + bytes([header_len[0] | 0x80]) + header_len[1:] + key
    return header + bytes(value ^ key[index % 4] for index, value in enumerate(payload))


WEBSOCKET_REQUEST = (
    b"GET /ocpp/CP001 HTTP/1.1\r\n"
    b"Host: 192.0.2.1:8080\r\n"
    b"Upgrade: websocket\r\n"
    b"Connection: Upgrade\r\n"
    b"Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==\r\n"  # gitleaks:allow
    b"Sec-WebSocket-Version: 13\r\n"
    b"Sec-WebSocket-Protocol: ocpp1.6\r\n"
    b"\r\n"
)
WEBSOCKET_RESPONSE = (
    b"HTTP/1.1 101 Switching Protocols\r\n"
    b"Upgrade: websocket\r\n"
    b"Connection: Upgrade\r\n"
    b"Sec-WebSocket-Accept: HSmrc0sMlYUkAGmm5OPpG2HaGWk=\r\n"
    b"Sec-WebSocket-Protocol: ocpp1.6\r\n"
    b"\r\n"
)


def benign_session(start: float, client_port: int) -> Session:
    """Low/stable packet, byte and ip-event counts for one baseline window."""

    session = Session(client_port)
    session.open(start)
    session.request_response(start + 0.20, heartbeats=1)
    session.close(start + 0.60)
    return session


def burst_session(start: float, client_port: int, heartbeats: int) -> Session:
    """Heartbeat flood: same protocol shape, multiplied counts (z >= 3)."""

    session = Session(client_port)
    session.open(start)
    session.request_response(start + 0.20, heartbeats)
    session.close(start + 0.30 + heartbeats * 0.05)
    return session


def build(path: str) -> None:
    frames: list[tuple[float, bytes]] = []
    sessions = [
        benign_session(BASE_EPOCH + offset, 34000 + index)
        for index, offset in enumerate(BASELINE_OFFSETS)
    ]
    sessions.append(
        burst_session(BASE_EPOCH + BURST_OFFSET, 34100, heartbeats=BURST_HEARTBEATS)
    )
    sessions.append(benign_session(BASE_EPOCH + TRAILING_OFFSET, 34200))
    for session in sessions:
        frames.extend(session.frames)
    frames.sort(key=lambda item: item[0])
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for at, frame in frames:
            seconds = int(at)
            micros = int(round((at - seconds) * 1_000_000))
            handle.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
            handle.write(frame)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Write a deterministic multi-window synthetic OCPP PCAP: benign "
            "baseline sessions in distinct canonical windows, a heartbeat-flood "
            "burst, then watermark-advancing trailing evidence."
        )
    )
    parser.add_argument("output", help="destination PCAP path")
    args = parser.parse_args()
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    build(args.output)
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
