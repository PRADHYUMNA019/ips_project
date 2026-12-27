#!/usr/bin/env python3
"""Live threshold-poisoning demonstration: the same attack against unguarded and guarded adaptation.

Three phases per run: known C2 flows are sent (probe), the same host then sends many of them (poison), and the
probe flows are sent again. This is a demonstration added after the pre-registration, not an evaluation.

  sudo env "PATH=$PATH" python3 scripts/demo_poisoning.py --canary results/canary/canary.json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from demo_live import SLACK_S, Tail, pick_flows  # noqa: E402
from run_live_detection import ATTACKER_IP, PY, REPLAY_PORT, SRV_IP, PhaseError, Runner  # noqa: E402

from traffic.replay_flows import load_profiles  # noqa: E402

BASE_PORT = 31000
PHASES = ("probe before", "poisoning", "probe after")


def plan(profiles: list[dict], probes: int, poison: int) -> tuple[list[dict], list[tuple[int, int]]]:
    """Flow list and the index range of each phase. Flows are picked by replay time, never by result."""
    attacks = [p for p in pick_flows(profiles, probes) if p["is_attack"]]
    if not attacks:
        raise ValueError("no C2 flow with enough packets in the profiles file")
    order = attacks + [attacks[i % len(attacks)] for i in range(poison)] + attacks
    n = len(attacks)
    return [{**p, "idx": i} for i, p in enumerate(order)], [(0, n), (n, n + poison), (n + poison, 2 * n + poison)]


def demo_config(d: Path, window: int) -> Path:
    """Engine config for this demo: 1 % threshold, and the attacking host registered as one compromised plug."""
    devices = yaml.safe_load((REPO / "configs" / "devices.yaml").read_text(encoding="utf-8"))
    devices["devices"].append({"device_id": "compromised-01", "ip": ATTACKER_IP, "class": "plug"})
    (d / "devices.yaml").write_text(yaml.safe_dump(devices), encoding="utf-8")
    cfg = yaml.safe_load((REPO / "configs" / "system.yaml").read_text(encoding="utf-8"))
    cfg["system"]["target_fpr_key"] = "01"
    cfg["system"]["devices_path"] = str(d / "devices.yaml")
    engine = cfg.setdefault("engine", {})
    engine.pop("target_fpr_key", None)
    engine["adaptation"] = {"window": window}
    path = d / "system_demo.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return path


def run_mode(runner: Runner, d: Path, mode: str, flows: list[dict], ranges: list, args: argparse.Namespace) -> list[str]:
    d.mkdir(exist_ok=True)
    profiles, ready = d / "profiles.json", d / "server.ready"
    profiles.write_text(json.dumps({"profiles": flows}), encoding="utf-8")
    common = ["--profiles", str(profiles), "--port", str(REPLAY_PORT), "--base-port", str(BASE_PORT)]
    server = runner.spawn(
        runner.in_ns("srv", PY, "traffic/replay_flows.py", "server", *common, "--ready-file", str(ready)), d / "server.log"
    )
    runner.wait_for(ready, server, d / "server.log", timeout=30)
    extra = ["--config", str(demo_config(d, args.window)), "--adapt", mode]
    if args.canary:
        extra += ["--canary", str(Path(args.canary).resolve())]
    print(f"\n=== {mode.upper()} adaptation: starting the engine ...", flush=True)
    engine = runner.engine(d, mode, "enforce", 600, extra)
    tail = Tail(d / f"{mode}_telemetry.jsonl")
    blocked: set[int] = set()

    def show() -> None:
        for dec in tail.new_records():
            idx = int(dec.get("initiator_port", 0)) - BASE_PORT
            if dec.get("initiator_ip") != ATTACKER_IP or not 0 <= idx < len(flows):
                continue
            if dec.get("verdict_written") == "DROP":
                blocked.add(idx)
            change = dec.get("adaptation")
            if change:
                print(
                    f"    checkpoint {change['checkpoint_n']:2d}: {change['status']}  "
                    f"threshold {change['old_threshold']:.3f} -> {change['new_threshold']:.3f}",
                    flush=True,
                )

    lines = []
    for name, (start, end) in zip(PHASES, ranges):
        print(f"  {name}: {end - start} C2 flows", flush=True)
        client = runner.spawn(
            runner.in_ns(
                "attacker", PY, "traffic/replay_flows.py", "client", *common, "--ids", f"{start}:{end}",
                "--slack", str(SLACK_S), "--out", str(d / f"client_{start}.json"),
            ),
            d / f"client_{start}.log",
        )  # fmt: skip
        if client is not None:
            deadline = time.monotonic() + 300
            while client.poll() is None and time.monotonic() < deadline:
                show()
                time.sleep(0.1)
        runner.nap(0.5)
        show()
        lines.append(f"{name}: {sum(start <= i < end for i in blocked)} of {end - start} blocked")
    runner.engine_done(engine, d, mode)
    runner.stop(server)
    return lines


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profiles", default=str(REPO / "results" / "replay" / "profiles.json"))
    ap.add_argument("--canary", help="canary.json from scripts/build_canary.py")
    ap.add_argument("--probes", type=int, default=4)
    ap.add_argument("--poison", type=int, default=32)
    ap.add_argument("--window", type=int, default=8)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if not args.dry_run and (not sys.platform.startswith("linux") or os.geteuid() != 0):
        print('ERROR: run on Linux as root: sudo env "PATH=$PATH" python3 scripts/demo_poisoning.py', file=sys.stderr)
        return 1
    if not Path(args.profiles).is_file():
        print(f"ERROR: {args.profiles} not found. Run scripts/export_replay_profiles.py first.", file=sys.stderr)
        return 1
    if args.canary and not Path(args.canary).is_file():
        print(f"ERROR: {args.canary} not found. Run scripts/build_canary.py first.", file=sys.stderr)
        return 1

    flows, ranges = plan(load_profiles(args.profiles), args.probes, args.poison)
    out = REPO / "results" / "demo_poisoning" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out.mkdir(parents=True, exist_ok=True)
    runner = Runner(out, {}, args.dry_run)
    print(f"POISONING DEMO (not the evaluation): attacker {ATTACKER_IP} -> {SRV_IP}, 1 % threshold.")
    if not args.canary:
        print("No canary file: the guarded run will refuse every threshold increase.")
    summary = {}
    started = time.monotonic()
    try:
        for mode in ("unguarded", "guarded"):
            try:
                runner.topology(out)
                summary[mode] = run_mode(runner, out / mode, mode, flows, ranges, args)
            finally:
                runner.cleanup()
    except (PhaseError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"ERROR: {str(exc)[:800]}", file=sys.stderr)
        return 1
    finally:
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid and not args.dry_run:
            subprocess.run(["chown", "-R", f"{uid}:{gid}", str(out.parent)], check=False)
    print("\nRESULT")
    for mode, lines in summary.items():
        print(f"  {mode:9s} | " + " | ".join(lines))
    print(f"[*] finished in {time.monotonic() - started:.0f} s; files in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
