#!/usr/bin/env python3
"""Latency probe for Minecraft Java sessions on the edge.

Diagnostic tool for high-ping/timeout reports. Every second it reads the
kernel's TCP state (ss -tni) for both halves of each session:

  client   player <-> edge-sentry (:25565)
  backend  gate   <-> backend     (dport 25565, over WireGuard)

and additionally measures the ICMP RTT to the backend through the tunnel.

On a spike this tells you WHERE it originates:

  - client side stalls (unacked > 0, no ACK for long)  -> path to the player
  - backend side silent (nothing received for long)     -> backend/proxy behind it
  - WG RTT jumps                                        -> tunnel/uplink

Minecraft traffic is encrypted after login; the TCP layer is the most precise
view the edge has. An active client sends at least once per second, and so does
the server, so several seconds of silence are a real signal.

Output:
  - Prometheus metrics on --listen (default 127.0.0.1:9103)
  - one JSON line per anomaly on stdout (-> journald -> Loki)

No third-party libraries. Needs no privileges besides ss and ping.
"""

import argparse
import http.server
import json
import re
import subprocess
import sys
import threading
import time

FIELD = re.compile(r"(\w+):([\d.]+)(?:/([\d.]+))?")
ADDR = re.compile(r"^\S+\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)")

# Only consider sessions that already carried payload data. Fresh connections
# (status pings, login) are short and skew the stall values.
MIN_BYTES = 256 * 1024


def host(addr):
    a = addr.rsplit(":", 1)[0]
    return a.replace("[::ffff:", "").strip("[]")


def sample(game_port):
    out = subprocess.run(
        ["ss", "-tniH", "state", "established",
         f"( sport = :{game_port} or dport = :{game_port} )"],
        capture_output=True, text=True, timeout=5).stdout.splitlines()
    conns = []
    i = 0
    while i < len(out):
        m = ADDR.match("x " + out[i])
        if not m or i + 1 >= len(out):
            i += 1
            continue
        recvq, sendq, local, peer = m.groups()
        info = {}
        for k, v, total in FIELD.findall(out[i + 1]):
            # "retrans:current/total" - total is the meaningful value.
            info.setdefault(k, float(total) if k == "retrans" and total else float(v))
        i += 2
        if local.endswith(f":{game_port}"):
            side = "client"
        elif peer.endswith(f":{game_port}") and not host(peer).startswith("127."):
            side = "backend"
        else:
            continue  # sentry -> gate on loopback
        if info.get("bytes_received", 0) + info.get("bytes_acked", 0) < MIN_BYTES:
            continue
        conns.append({
            "side": side,
            "peer": host(peer) if side == "client" else peer,
            "sendq": int(sendq),
            "rtt_ms": info.get("rtt", 0.0),
            "minrtt_ms": info.get("minrtt", 0.0),
            "unacked": int(info.get("unacked", 0)),
            "lastrcv_ms": int(info.get("lastrcv", 0)),
            "lastack_ms": int(info.get("lastack", 0)),
            "retrans_total": int(info.get("retrans", 0)),
            "rto_ms": info.get("rto", 0.0),
        })
    return conns


def wg_rtt(target):
    try:
        r = subprocess.run(["ping", "-n", "-c", "1", "-W", "1", target],
                           capture_output=True, text=True, timeout=3).stdout
        m = re.search(r"time=([\d.]+)", r)
        return float(m.group(1)) if m else None
    except subprocess.TimeoutExpired:
        return None


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.text = ""


def render(conns, wg, stalls_total, wg_enabled):
    lines = []

    def g(name, help_, value, labels=""):
        lines.append(f"# HELP {name} {help_}")
        lines.append(f"# TYPE {name} gauge")
        lines.append(f"{name}{labels} {value}")

    for side in ("client", "backend"):
        cs = [c for c in conns if c["side"] == side]
        lab = f'{{side="{side}"}}'
        g(f"edge_probe_sessions", "Sessions with payload data", len(cs), lab)
        g(f"edge_probe_rtt_max_ms", "Highest smoothed TCP RTT", max((c["rtt_ms"] for c in cs), default=0), lab)
        g(f"edge_probe_stall_max_ms", "Longest silence (lastrcv) of a session", max((c["lastrcv_ms"] for c in cs), default=0), lab)
        g(f"edge_probe_unacked_max", "Most unacknowledged segments", max((c["unacked"] for c in cs), default=0), lab)
    if wg_enabled:
        lines.append("# HELP edge_probe_wg_rtt_ms ICMP RTT to the backend through the tunnel (-1 = no echo)")
        lines.append("# TYPE edge_probe_wg_rtt_ms gauge")
        lines.append(f"edge_probe_wg_rtt_ms {wg if wg is not None else -1}")
    lines.append("# HELP edge_probe_stalls_total Stalls detected since start")
    lines.append("# TYPE edge_probe_stalls_total counter")
    for side, n in stalls_total.items():
        lines.append(f'edge_probe_stalls_total{{side="{side}"}} {n}')
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--listen", default="127.0.0.1:9103")
    ap.add_argument("--port", type=int, default=25565)
    ap.add_argument("--wg-target", default="",
                    help="address across the tunnel to ping (e.g. the origin's WireGuard IP); empty disables")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--stall-ms", type=int, default=2000,
                    help="silence/ACK gap at which a session counts as stalled")
    ap.add_argument("--rtt-ms", type=float, default=300,
                    help="TCP RTT at which a session is reported")
    ap.add_argument("--wg-ms", type=float, default=50)
    ap.add_argument("--once", action="store_true", help="print one measurement and exit")
    args = ap.parse_args()

    state = State()
    stalls_total = {"client": 0, "backend": 0, "wg": 0}

    if not args.once:
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with state.lock:
                    body = state.text.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        h, p = args.listen.rsplit(":", 1)
        srv = http.server.ThreadingHTTPServer((h, int(p)), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    # Report once per session per stall episode, not every second.
    open_stalls = set()
    while True:
        t0 = time.time()
        try:
            conns = sample(args.port)
        except Exception as e:  # ss must never terminate the probe
            print(json.dumps({"event": "sample_error", "err": str(e)}), flush=True)
            conns = []
        wg = wg_rtt(args.wg_target) if args.wg_target else None
        now = time.strftime("%Y-%m-%dT%H:%M:%S%z")

        if args.once:
            print(json.dumps({"ts": now, "wg_rtt_ms": wg, "conns": conns}, indent=1))
            return

        current = set()
        for c in conns:
            stalled = (c["lastrcv_ms"] >= args.stall_ms or
                       (c["unacked"] > 0 and c["lastack_ms"] >= args.stall_ms))
            slow = c["rtt_ms"] >= args.rtt_ms
            if not (stalled or slow):
                continue
            key = (c["side"], c["peer"])
            current.add(key)
            if key in open_stalls:
                continue
            if stalled:
                stalls_total[c["side"]] += 1
            print(json.dumps({"ts": now, "event": "stall" if stalled else "slow",
                              "wg_rtt_ms": wg, **c}), flush=True)
        open_stalls = current

        if args.wg_target and (wg is None or wg >= args.wg_ms):
            stalls_total["wg"] += 1
            print(json.dumps({"ts": now, "event": "wg_slow", "wg_rtt_ms": wg}), flush=True)

        with state.lock:
            state.text = render(conns, wg, stalls_total, bool(args.wg_target))
        time.sleep(max(0.0, args.interval - (time.time() - t0)))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
