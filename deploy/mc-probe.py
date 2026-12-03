#!/usr/bin/env python3
"""Minecraft Java status ping against the edge.

Verification tool: checks whether a hostname gets through the whole chain
(XDP -> nftables -> edge-sentry -> gate -> backend) to the server, and what
comes back.

No third-party libraries, so it runs on any node without installation. It only
uses the status path (next-state 1), so it never enters the login state and
creates no player session.

Usage:
    mc-probe.py <hostname> [--addr IP] [--port 25565] [--protocol 774]

The hostname is sent in the handshake; that is the value the edge routes on.
--addr controls where the connection actually goes; without it the hostname is
resolved.

Exits 0 on a valid reply, 1 on rejection or error. This lets you verify that
allowed hostnames pass AND disallowed ones are rejected:

    mc-probe.py mc.example.com        # expects success
    mc-probe.py 192.0.2.10            # expects rejection
"""

import argparse
import json
import socket
import struct
import sys

# A status ping is tiny. Anything larger is a malfunction or an attack attempt
# and is not read.
MAX_RESPONSE = 512 * 1024


def write_varint(value: int) -> bytes:
    out = b""
    while True:
        chunk = value & 0x7F
        value >>= 7
        out += bytes([chunk | 0x80]) if value else bytes([chunk])
        if not value:
            return out


def read_varint(sock: socket.socket) -> int:
    number, shift = 0, 0
    for _ in range(5):  # a VarInt is never longer than 5 bytes
        data = sock.recv(1)
        if not data:
            raise EOFError("connection closed while reading varint")
        number |= (data[0] & 0x7F) << shift
        if not data[0] & 0x80:
            return number
        shift += 7
    raise ValueError("varint longer than 5 bytes")


def read_exactly(sock: socket.socket, count: int) -> bytes:
    if count > MAX_RESPONSE:
        raise ValueError(f"response of {count} bytes exceeds sane limit")
    buf = b""
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise EOFError("connection closed mid-response")
        buf += chunk
    return buf


def probe(hostname: str, addr: str, port: int, protocol: int, timeout: float) -> dict:
    with socket.create_connection((addr, port), timeout=timeout) as sock:
        sock.settimeout(timeout)

        # Handshake, next-state 1 (status)
        payload = (
            b"\x00"
            + write_varint(protocol)
            + write_varint(len(hostname.encode()))
            + hostname.encode()
            + struct.pack(">H", port)
            + write_varint(1)
        )
        sock.sendall(write_varint(len(payload)) + payload)

        # Status request
        sock.sendall(write_varint(1) + b"\x00")

        read_varint(sock)  # packet length
        read_varint(sock)  # packet ID
        return json.loads(read_exactly(sock, read_varint(sock)).decode("utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("hostname", help="hostname in the handshake (routing key)")
    ap.add_argument("--addr", help="actual connection target (default: hostname)")
    ap.add_argument("--port", type=int, default=25565)
    ap.add_argument("--protocol", type=int, default=774, help="protocol version")
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--json", action="store_true", help="print the raw reply")
    args = ap.parse_args()

    target = args.addr or args.hostname
    try:
        data = probe(args.hostname, target, args.port, args.protocol, args.timeout)
    except Exception as exc:  # noqa: BLE001 - any error counts as "rejected" here
        print(f"REJECTED  {args.hostname} via {target}:{args.port}"
              f"  ({type(exc).__name__}: {exc})")
        return 1

    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0

    version = data.get("version", {})
    players = data.get("players", {})
    print(f"OK         {args.hostname} via {target}:{args.port}")
    print(f"  MOTD     {str(data.get('description'))[:80]}")
    print(f"  Version  {version.get('name')} (protocol {version.get('protocol')})")
    print(f"  Players  {players.get('online')}/{players.get('max')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
