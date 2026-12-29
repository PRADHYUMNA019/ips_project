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
CHECKPOINTS = (4, 8, 16)  # payload-packet counts at which the kernel reports a flow (configs/system.yaml)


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


def to_send(profile: dict) -> dict:
    """The part of a profile that can change a result: up to the last checkpoint it reaches.

    No model ever sees packets after that checkpoint, so sending them (and waiting out their gaps) only costs time.
    """
    n = max((k for k in CHECKPOINTS if k <= len(profile["sizes"])), default=0)
    return {
        **profile,
        "sizes": profile["sizes"][:n],
        "dirs": profile["dirs"][:n],
        "gaps_ms": profile["gaps_ms"][: max(0, n - 1)],
    }


def select_profiles(profiles: list[dict], limit: int) -> list[dict]:
    """All profiles, or for a quick run the first limit/2 of each class (0 = no limit)."""
    if not limit:
        return profiles
    chosen = []
    for cls in (0, 1):
        chosen += [p for p in profiles if p["is_attack"] == cls][: limit // 2]
    return sorted(chosen, key=lambda p: p["idx"])


def longest_first(profiles: list[dict], full_window: bool = False) -> list[dict]:
    """Start long flows first so the run does not end with one worker finishing a long flow alone."""
    return sorted(profiles, key=lambda p: (-sum((p if full_window else to_send(p))["gaps_ms"]), p["idx"]))


def scheduled_seconds(durations: list[float], workers: int = 4) -> float:
    """Wall time of the recorded gaps alone, each flow going to the first free worker."""
    busy = [0.0] * workers
    for d in durations:
        i = busy.index(min(busy))
        busy[i] += d
    return max(busy)


def recv_exact(sock: socket.socket, n: int, got: list[int] | None = None) -> None:
    """Read n bytes. got[0] grows with every chunk, so a transfer that is cut off is still counted."""
    left = n
    while left > 0:
        chunk = sock.recv(left)
        if not chunk:
            raise ConnectionError("peer closed early")
        left -= len(chunk)
        if got is not None:
            got[0] += len(chunk)


def run_side(sock: socket.socket, profile: dict, side: int, got: list[int] | None = None) -> int:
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
            recv_exact(sock, size, got)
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


def serve(
    profiles: list[dict], host: str, port: int, base_port: int, ready_file: str | None,
    rx_log: str | None = None, full_window: bool = False,
) -> None:  # fmt: skip
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(128)
    if ready_file:
        with open(ready_file, "w", encoding="utf-8") as f:
            f.write("ready\n")

    lock = threading.Lock()

    def note(record: dict) -> None:
        if rx_log:
            with lock, open(rx_log, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")

    def handle(conn: socket.socket, peer_port: int) -> None:
        idx = peer_port - base_port
        with conn:
            if not 0 <= idx < len(profiles):
                return
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            got = [0]
            note({"idx": idx, "event": "start"})
            try:
                run_side(conn, profiles[idx] if full_window else to_send(profiles[idx]), 1, got)
                finish(conn)
            except OSError:
                pass
            note({"idx": idx, "event": "end", "rx_bytes": got[0]})

    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr[1]), daemon=True).start()


def play_one(profile: dict, target: str, port: int, base_port: int, full_window: bool = False) -> dict:
    sport = base_port + profile["idx"]
    result = {"idx": profile["idx"], "sport": sport, "completed": False, "error": "", "seconds": 0.0, "close_s": 0.0}
    got = [0]
    started = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.bind(("", sport))
        sock.settimeout(SLACK_S)
        sock.connect((target, port))
        run_side(sock, profile if full_window else to_send(profile), 0, got)
        result["completed"] = True
        closing = time.monotonic()
        finish(sock)
        result["close_s"] = round(time.monotonic() - closing, 3)
    except OSError as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        sock.close()
        result["rx_bytes"] = got[0]
        result["seconds"] = round(time.monotonic() - started, 3)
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
    ap.add_argument("--concurrency", type=int, default=4)
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--limit", type=int, default=0, help="quick runs only: replay this many flows (half per class)")
    ap.add_argument("--ids", help="client: only flows with START <= idx < END, written as START:END")
    ap.add_argument("--out", help="client/probe results JSON")
    ap.add_argument("--ready-file")
    ap.add_argument("--full-window", action="store_true", help="send every recorded packet, not only up to a checkpoint")
    ap.add_argument("--rx-log", help="server: append the payload bytes received on each connection")
    ap.add_argument("--slack", type=float, default=SLACK_S, help="socket wait beyond the recorded gap (demo only)")
    args = ap.parse_args()
    globals()["SLACK_S"] = args.slack

    if args.role == "server":
        serve(load_profiles(args.profiles), "0.0.0.0", args.port, args.base_port, args.ready_file, args.rx_log, args.full_window)
        return 0

    assert_isolated_target(args.target)
    if args.role == "probe":
        payload = {"attempts": args.count, "succeeded": probe(args.target, args.port, args.count)}
    else:
        selected = select_profiles(load_profiles(args.profiles), args.limit)
        if args.ids:
            start, end = (int(x) for x in args.ids.split(":"))
            selected = [p for p in selected if start <= p["idx"] < end]
        profiles = longest_first(selected, args.full_window)
        pacer = Pacer(MAX_NEW_PER_S)

        def paced(profile: dict) -> dict:
            pacer.wait()
            return play_one(profile, args.target, args.port, args.base_port, args.full_window)

        with ThreadPoolExecutor(max_workers=max(1, min(16, args.concurrency))) as pool:
            results = list(pool.map(paced, profiles))
        payload = {
            "flows": results,
            "completed": sum(r["completed"] for r in results),
            "total": len(results),
            "worker_seconds": round(sum(r["seconds"] for r in results), 1),
            "close_seconds": round(sum(r["close_s"] for r in results), 1),
        }
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(payload, f)
    print(json.dumps({k: v for k, v in payload.items() if k != "flows"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
