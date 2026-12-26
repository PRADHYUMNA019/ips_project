#!/usr/bin/env python3
"""Replay flow profiles (payload size, direction, gap) over raw TCP between two testbed namespaces.

The client binds source port base+index, so the server knows which profile a connection carries.
Only payload sizes, directions and timing are reproduced; payload bytes are zeros.

  server: ip netns exec srv      python3 traffic/replay_flows.py server --profiles P --base-port 20000
  client: ip netns exec attacker python3 traffic/replay_flows.py client --profiles P --base-port 20000
  probe:  ip netns exec sensor-01 python3 traffic/replay_flows.py probe --count 20
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_DIR)
from traffic.attacks._safety_guard import assert_isolated_target  # noqa: E402

SLACK_S = 5.0
# New connections per second from the client. Must stay under the Tier-0 SYN limit (50/s, burst 100 in
# configs/system.yaml), or the kernel blocks the replaying host for 30 s and the run measures the limiter instead.
MAX_NEW_PER_S = 20.0


class Pacer:
    """Space connection starts at least 1/rate seconds apart, across threads."""

    def __init__(self, rate: float):
        self.interval = 1.0 / rate
        self.lock = threading.Lock()
        self.next_start = 0.0

    def wait(self) -> None:
        with self.lock:
            now = time.monotonic()
            start = max(now, self.next_start)
            self.next_start = start + self.interval
        time.sleep(max(0.0, start - now))


def load_profiles(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)["profiles"]


def recv_exact(sock: socket.socket, n: int) -> None:
    left = n
    while left > 0:
        chunk = sock.recv(left)
        if not chunk:
            raise ConnectionError("peer closed early")
        left -= len(chunk)


def run_side(sock: socket.socket, profile: dict, side: int) -> int:
    """Play one side of a profile (0 = client/LAN, 1 = server/WAN). Returns packets completed."""
    done = 0
    for i, (size, direction) in enumerate(zip(profile["sizes"], profile["dirs"])):
        gap_s = profile["gaps_ms"][i - 1] / 1000.0 if i else 0.0
        if direction == side:
            if gap_s > 0:
                time.sleep(gap_s)
            sock.sendall(bytes(size))
        else:
            sock.settimeout(gap_s + SLACK_S)
            recv_exact(sock, size)
        done += 1
    return done


def finish(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_WR)
        sock.settimeout(SLACK_S)
        while sock.recv(4096):
            pass
    except OSError:
        pass


def serve(profiles: list[dict], host: str, port: int, base_port: int, ready_file: str | None) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(128)
    if ready_file:
        with open(ready_file, "w", encoding="utf-8") as f:
            f.write("ready\n")

    def handle(conn: socket.socket, peer_port: int) -> None:
        idx = peer_port - base_port
        with conn:
            if not 0 <= idx < len(profiles):
                return
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                run_side(conn, profiles[idx], 1)
                finish(conn)
            except OSError:
                pass

    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr[1]), daemon=True).start()


def play_one(profile: dict, target: str, port: int, base_port: int) -> dict:
    sport = base_port + profile["idx"]
    result = {"idx": profile["idx"], "sport": sport, "completed": False, "error": ""}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.bind(("", sport))
        sock.settimeout(SLACK_S)
        sock.connect((target, port))
        run_side(sock, profile, 0)
        result["completed"] = True
        finish(sock)
    except OSError as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        sock.close()
    return result


def probe(target: str, port: int, count: int) -> int:
    """Bystander check: ordinary TLS connections from another host. Returns the number that succeeded."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # self-signed lab certificate
    ok = 0
    for _ in range(count):
        try:
            with socket.create_connection((target, port), timeout=2.0) as raw, ctx.wrap_socket(raw) as tls:
                tls.sendall(b"probe")
                if tls.recv(64):
                    ok += 1
        except OSError:
            pass
        time.sleep(0.2)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("role", choices=["server", "client", "probe"])
    ap.add_argument("--profiles")
    ap.add_argument("--target", default="10.0.2.10")
    ap.add_argument("--port", type=int, default=9443)
    ap.add_argument("--base-port", type=int, default=20000)
    ap.add_argument("--concurrency", type=int, default=16)
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--out", help="client/probe results JSON")
    ap.add_argument("--ready-file")
    args = ap.parse_args()

    if args.role == "server":
        serve(load_profiles(args.profiles), "0.0.0.0", args.port, args.base_port, args.ready_file)
        return 0

    assert_isolated_target(args.target)
    if args.role == "probe":
        payload = {"attempts": args.count, "succeeded": probe(args.target, args.port, args.count)}
    else:
        profiles = load_profiles(args.profiles)
        pacer = Pacer(MAX_NEW_PER_S)

        def paced(profile: dict) -> dict:
            pacer.wait()
            return play_one(profile, args.target, args.port, args.base_port)

        with ThreadPoolExecutor(max_workers=max(1, min(16, args.concurrency))) as pool:
            results = list(pool.map(paced, profiles))
        payload = {"flows": results, "completed": sum(r["completed"] for r in results), "total": len(results)}
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(payload, f)
    print(json.dumps({k: v for k, v in payload.items() if k != "flows"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
