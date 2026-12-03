#!/usr/bin/env python3
"""RakNet/Bedrock probe against the edge.

Sends a valid RakNet Unconnected Ping and, optionally, deliberately invalid
datagrams. This verifies the XDP RakNet validation without waiting for real
Bedrock players:

    valid packet   -> raknet_validated must rise, raknet_invalid must not
    invalid packet -> raknet_invalid must rise

This matters because a wrong magic offset in the filter would drop every
Bedrock player, and without this test that only surfaces when someone complains.

No third-party libraries; runs on any node.

Usage:
    bedrock-probe.py <host> [--port 19132] [--invalid] [--count 1]
"""

import argparse
import os
import socket
import struct
import sys
import time

# RakNet OFFLINE_MESSAGE_DATA_ID.
MAGIC = bytes([
    0x00, 0xFF, 0xFF, 0x00, 0xFE, 0xFE, 0xFE, 0xFE,
    0xFD, 0xFD, 0xFD, 0xFD, 0x12, 0x34, 0x56, 0x78,
])

ID_UNCONNECTED_PING = 0x01
ID_UNCONNECTED_PONG = 0x1C
ID_OPEN_CONNECTION_REQUEST_1 = 0x05


def unconnected_ping() -> bytes:
    """0x01 | 8 byte time | 16 byte magic | 8 byte client GUID."""
    return (
        bytes([ID_UNCONNECTED_PING])
        + struct.pack(">q", int(time.time() * 1000))
        + MAGIC
        + os.urandom(8)
    )


def open_connection_request_1() -> bytes:
    """0x05 | 16 byte magic | 1 byte protocol version | padding.

    Different magic offset than the ping (1 instead of 9), exactly where a
    filter can go wrong.
    """
    return bytes([ID_OPEN_CONNECTION_REQUEST_1]) + MAGIC + bytes([11]) + b"\x00" * 46


def invalid_packet() -> bytes:
    """Valid packet ID, broken magic: must be dropped."""
    broken = bytearray(MAGIC)
    broken[0] ^= 0xFF
    return (
        bytes([ID_UNCONNECTED_PING])
        + struct.pack(">q", int(time.time() * 1000))
        + bytes(broken)
        + os.urandom(8)
    )


def random_garbage() -> bytes:
    """Pure random data, like a typical UDP flood."""
    return os.urandom(64)


def send(host: str, port: int, payload: bytes, timeout: float):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload, (host, port))
        try:
            data, _ = sock.recvfrom(4096)
            return data
        except socket.timeout:
            return None
    finally:
        sock.close()


def describe(data: bytes) -> str:
    if not data:
        return "no reply"
    if data[0] == ID_UNCONNECTED_PONG:
        # 0x1C | 8 byte time | 8 byte server GUID | 16 byte magic | 2 byte length | MOTD
        try:
            length = struct.unpack(">H", data[33:35])[0]
            motd = data[35:35 + length].decode("utf-8", "replace")
            return f"Pong: {motd.split(';')[1] if ';' in motd else motd[:60]}"
        except Exception:
            return f"Pong ({len(data)} bytes, not parseable)"
    return f"Reply with ID 0x{data[0]:02x} ({len(data)} bytes)"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("host")
    ap.add_argument("--port", type=int, default=19132)
    ap.add_argument("--count", type=int, default=1, help="packets per variant")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--kind", default="ping",
                    choices=["ping", "openconn", "invalid", "garbage", "all"],
                    help="which variant to send")
    args = ap.parse_args()

    variants = {
        "ping":     ("valid Unconnected Ping (magic at offset 9)", unconnected_ping),
        "openconn": ("valid Open Connection Request 1 (magic at offset 1)", open_connection_request_1),
        "invalid":  ("valid ID, broken magic", invalid_packet),
        "garbage":  ("pure random", random_garbage),
    }
    chosen = list(variants) if args.kind == "all" else [args.kind]

    for name in chosen:
        label, build = variants[name]
        print(f"{name:9s} {label}")
        for _ in range(args.count):
            reply = send(args.host, args.port, build(), args.timeout)
            print(f"          -> {describe(reply)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
