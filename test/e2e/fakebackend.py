#!/usr/bin/env python3
"""Stand-in game backend for the end-to-end test.

Listens on one address and answers like the real servers behind the edge,
reporting the client address it saw so the test can check that players keep
their real IP:

- TCP 25565: Minecraft Java status. Requires a PROXY v2 header first, like
  Paper with proxies.proxy-protocol: true. The MOTD is "client=<ip>".
- UDP 19132: RakNet unconnected ping -> pong with "MCPE;client=<ip>;...".
- TCP 19132: HTTP 404, like Geyser's built-in NetherNet signaling.

- UDP 19134 on all addresses (IPv4 and IPv6): the same pong from a wildcard
  socket, like the Bedrock Dedicated Server.

Usage: fakebackend.py <ipv4-address> [<ipv6-address>]
"""

import json
import socket
import struct
import sys
import threading

PROXY_SIG = b"\r\n\r\n\x00\r\nQUIT\n"
MAGIC = bytes.fromhex("00ffff00fefefefefdfdfdfd12345678")


def read_exactly(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def read_varint(conn):
    value = 0
    for i in range(5):
        b = read_exactly(conn, 1)[0]
        value |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            return value
    raise ValueError("varint too long")


def varint(v):
    out = b""
    while True:
        b = v & 0x7F
        v >>= 7
        out += bytes([b | 0x80]) if v else bytes([b])
        if not v:
            return out


def java(conn):
    with conn:
        conn.settimeout(10)
        head = read_exactly(conn, 16)
        if head[:12] != PROXY_SIG:
            return  # no PROXY header: refuse, like a strict backend
        fam, length = head[13], struct.unpack(">H", head[14:16])[0]
        addr = read_exactly(conn, length)
        if fam >> 4 != 1:  # IPv4 only; enough for the test
            return
        client = socket.inet_ntoa(addr[:4])
        hs = read_exactly(conn, read_varint(conn))
        proto = 0
        # handshake: id 0, protocol varint, ...
        i, shift = 1, 0
        while True:
            b = hs[i]
            proto |= (b & 0x7F) << shift
            i += 1
            shift += 7
            if not b & 0x80:
                break
        read_exactly(conn, read_varint(conn))  # status request
        body = json.dumps({
            "version": {"name": "fake", "protocol": proto},
            "players": {"max": 1, "online": 0},
            "description": {"text": f"client={client}"},
        }).encode()
        payload = b"\x00" + varint(len(body)) + body
        conn.sendall(varint(len(payload)) + payload)
        print(f"java status from {client}", flush=True)


def tcp_server(host, port, handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


def signaling(conn):
    with conn:
        conn.settimeout(5)
        try:
            conn.recv(4096)
        except OSError:
            pass
        conn.sendall(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n")


def raknet(host, port=19132, family=socket.AF_INET):
    s = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0 if host == "::" else 1)
    s.bind((host, port))
    while True:
        data, peer = s.recvfrom(2048)
        if len(data) >= 25 and data[0] in (0x01, 0x02) and data[9:25] == MAGIC:
            client = peer[0].removeprefix("::ffff:")
            motd = f"MCPE;client={client};1;1.0;0;1;1;fake;Survival".encode()
            s.sendto(b"\x1c" + data[1:9] + b"\x00" * 8 + MAGIC + struct.pack(">H", len(motd)) + motd, peer)
            print(f"raknet ping on {port} from {client}", flush=True)


def main():
    host = sys.argv[1]
    threading.Thread(target=tcp_server, args=(host, 25565, java), daemon=True).start()
    threading.Thread(target=tcp_server, args=(host, 19132, signaling), daemon=True).start()
    if len(sys.argv) > 2:
        threading.Thread(target=raknet, args=(sys.argv[2], 19132, socket.AF_INET6), daemon=True).start()
    threading.Thread(target=raknet, args=("::", 19134, socket.AF_INET6), daemon=True).start()
    raknet(host)


if __name__ == "__main__":
    main()
