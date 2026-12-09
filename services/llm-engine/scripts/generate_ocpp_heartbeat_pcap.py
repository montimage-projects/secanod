#!/usr/bin/env python3
"""Generate a tiny synthetic OCPP heartbeat-flood PCAP fixture."""

from __future__ import annotations

import argparse
import os
import struct
import time

MAC_CLIENT = bytes.fromhex("020000000001")
MAC_SERVER = bytes.fromhex("020000000002")
SERVER = bytes([192, 0, 2, 1])
SYN, ACK, PSH = 0x02, 0x10, 0x08
MIN_FRAME = 60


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
    def __init__(self) -> None:
        self.frames: list[bytes] = []
        self.client_ip = bytes([198, 18, 0, 1])
        self.client_port = 34000
        self.server_port = 8080
        self.client_seq = 1000
        self.server_seq = 500000

    def send(self, client: bool, data: bytes, flags: int) -> None:
        if client:
            frame = tcp_frame(
                self.client_ip,
                SERVER,
                self.client_port,
                self.server_port,
                self.client_seq,
                self.server_seq,
                flags,
                data,
            )
            self.client_seq += len(data) + (1 if flags & SYN else 0)
        else:
            frame = tcp_frame(
                SERVER,
                self.client_ip,
                self.server_port,
                self.client_port,
                self.server_seq,
                self.client_seq,
                flags,
                data,
            )
            self.server_seq += len(data) + (1 if flags & SYN else 0)
        self.frames.append(frame)

    def open(self) -> None:
        self.send(True, b"", SYN)
        self.send(False, b"", SYN | ACK)
        self.send(True, b"", ACK)

    def client(self, data: bytes) -> None:
        self.send(True, data, PSH | ACK)

    def server(self, data: bytes) -> None:
        self.send(False, data, PSH | ACK)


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


def build(path: str, count: int = 11) -> None:
    session = Session()
    session.open()
    request = (
        b"GET /ocpp/CP001 HTTP/1.1\r\n"
        b"Host: 192.0.2.1:8080\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: Upgrade\r\n"
        b"Sec-WebSocket-Key: x3JJHMbDL1EzLkh9GBhXDw==\r\n"  # gitleaks:allow
        b"Sec-WebSocket-Version: 13\r\n"
        b"Sec-WebSocket-Protocol: ocpp1.6\r\n"
        b"\r\n"
    )
    response = (
        b"HTTP/1.1 101 Switching Protocols\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: Upgrade\r\n"
        b"Sec-WebSocket-Accept: HSmrc0sMlYUkAGmm5OPpG2HaGWk=\r\n"
        b"Sec-WebSocket-Protocol: ocpp1.6\r\n"
        b"\r\n"
    )
    session.client(request)
    session.server(response)
    for index in range(count):
        payload = f'[2,"hb{index:08d}","Heartbeat",{{}}]'.encode()
        session.client(websocket_text(payload, masked=True))
    base = int(time.time())
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, frame in enumerate(session.frames):
            timestamp = base + index // 1000
            micros = (index % 1000) * 1000
            handle.write(struct.pack("<IIII", timestamp, micros, len(frame), len(frame)))
            handle.write(frame)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("output")
    parser.add_argument("--count", type=int, default=11)
    args = parser.parse_args()
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    build(args.output, args.count)
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
