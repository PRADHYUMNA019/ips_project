#!/usr/bin/env python3
"""Short live demonstration: real held-out flows blocked or allowed as you watch, then a SYN flood.

This is a demonstration, not an evaluation. The measured results come from scripts/run_live_detection.py.

  sudo env "PATH=$PATH" python3 scripts/demo_live.py              # both parts
  sudo env "PATH=$PATH" python3 scripts/demo_live.py --no-flood   # flows only
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from run_live_detection import ATTACKER_IP, PY, REPLAY_PORT, SRV_IP, TLS_PORT, PhaseError, Runner  # noqa: E402

from traffic.replay_flows import CHECKPOINTS, load_profiles, scheduled_seconds, to_send  # noqa: E402

BASE_PORT = 30000
MIN_PACKETS = 8  # flows this long reach at least two checkpoints
SLACK_S = 1.5  # how long the demo client waits on a blocked connection


def pick_flows(profiles: list[dict], per_class: int) -> list[dict]:
    """The quickest flows of each class with MIN_PACKETS or more. Chosen by replay time, never by result."""
    chosen = []
    for cls in (1, 0):
        pool = [p for p in profiles if p["is_attack"] == cls and len(p["sizes"]) >= MIN_PACKETS]
        chosen.append(sorted(pool, key=lambda p: (sum(to_send(p)["gaps_ms"]), p["idx"]))[:per_class])
    mixed = [p for pair in zip(*chosen) for p in pair]  # alternate the classes on screen
    return [{**p, "idx": i} for i, p in enumerate(mixed)]


def flow_line(dec: dict, prof: dict) -> str:
    kind = "C2 attack" if prof["is_attack"] else "benign   "
    action = {"DROP": "BLOCKED", "DROP_STICKY": "stays blocked", "BYPASS": "allowed"}.get(dec["verdict_written"], "keep watching")
    if action == "keep watching" and not any(dec["checkpoint_n"] < k <= len(prof["sizes"]) for k in CHECKPOINTS):
        action = "not blocked"  # no later checkpoint can be reached
    ms = dec.get("kernel_to_verdict_ms")
    timing = f"  ({ms:.1f} ms)" if ms is not None else ""
    return (
        f"flow {prof['idx'] + 1:2d}  actual: {kind}  after {dec['checkpoint_n']:2d} packets  "
        f"score {dec['score']:.3f} (limit {dec['threshold']:.3f})  -> {action}{timing}"
    )


class Tail:
    """Read the complete new lines of a JSON-lines file that another process is writing."""

    def __init__(self, path: Path):
        self.path, self.pos = path, 0

    def new_records(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open("rb") as f:
            f.seek(self.pos)
            data = f.read()
        data = data[: data.rfind(b"\n") + 1]
        self.pos += len(data)
        return [json.loads(line) for line in data.splitlines() if line.strip()]


def threshold_config(d: Path, fpr: str) -> list[str]:
    """Engine arguments for the pre-registered secondary threshold (1 % false positives); none for the primary."""
    if fpr == "0.001":
        return []
    cfg = yaml.safe_load((REPO / "configs" / "system.yaml").read_text(encoding="utf-8"))
    cfg["system"]["target_fpr_key"] = "01"
    cfg.get("engine", {}).pop("target_fpr_key", None)
    path = d / "system_fpr01.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return ["--config", str(path)]


def replay(runner: Runner, d: Path, flows: list[dict], engine_args: list[str]) -> None:
    profiles, ready = d / "profiles.json", d / "server.ready"
    profiles.write_text(json.dumps({"profiles": flows}), encoding="utf-8")
    common = ["--profiles", str(profiles), "--port", str(REPLAY_PORT), "--base-port", str(BASE_PORT)]
    server_cmd = runner.in_ns("srv", PY, "traffic/replay_flows.py", "server", *common, "--ready-file", str(ready))
    server = runner.spawn(server_cmd, d / "server.log")
    runner.wait_for(ready, server, d / "server.log", timeout=30)
    print("[*] loading the models and the kernel program ...", flush=True)
    engine = runner.engine(d, "replay", "enforce", 600, engine_args)
    client_cmd = runner.in_ns(
        "attacker", PY, "traffic/replay_flows.py", "client", *common, "--slack", str(SLACK_S), "--out", str(d / "client.json")
    )
    client = runner.spawn(client_cmd, d / "client.log")

    tail, blocked, seen = Tail(d / "replay_telemetry.jsonl"), set(), set()

    def show() -> None:
        for dec in tail.new_records():
            idx = int(dec.get("initiator_port", 0)) - BASE_PORT
            if "score" in dec and dec.get("initiator_ip") == ATTACKER_IP and 0 <= idx < len(flows):
                seen.add(idx)
                if dec["verdict_written"] == "DROP":
                    blocked.add(idx)
                print(flow_line(dec, flows[idx]), flush=True)

    if client is not None:
        deadline = time.monotonic() + 300
        while client.poll() is None and time.monotonic() < deadline:
            show()
            time.sleep(0.2)
    runner.engine_done(engine, d, "replay")
    show()
    runner.stop(server)

    for cls, label in ((1, "C2 attack flows blocked"), (0, "benign flows blocked   ")):
        group = [p["idx"] for p in flows if p["is_attack"] == cls]
        print(f"    {label}: {sum(i in blocked for i in group)} of {len(group)}")
    if len(seen) < len(flows):
        print(f"    no decision recorded for {len(flows) - len(seen)} flow(s)")


def flood(runner: Runner, d: Path) -> None:
    runner.tls_server(d)
    bystander = runner.devices()[0]
    print("[*] starting the engine again ...", flush=True)
    # observe mode: the kernel rate limiter still drops the flood, and the models block nothing
    engine = runner.engine(d, "flood", "observe", 120)
    print("[*] attacker floods the server with new connections for 8 seconds ...", flush=True)
    cmd = runner.in_ns(
        "attacker", PY, "traffic/attacks/a1_flood.py", "--target", SRV_IP, "--port", str(TLS_PORT), "--duration", "8",
        "--workers", "32", "--manifest", str(d / "manifest.csv"), "--run-id", "demo",
    )  # fmt: skip
    attack = runner.spawn(cmd, d / "attack.log")
    runner.nap(3)
    probe = runner.in_ns(bystander, PY, "traffic/replay_flows.py", "probe", "--port", str(TLS_PORT), "--count", "5")
    out = runner.run([*probe, "--out", str(d / "probe.json")], timeout=60)
    if attack is not None:
        attack.wait(timeout=60)
    runner.engine_done(engine, d, "flood")
    if out:
        result = json.loads((d / "probe.json").read_text(encoding="utf-8"))
        last = json.loads((d / "flood_metrics.jsonl").read_text(encoding="utf-8").splitlines()[-1])
        print(f"    packets dropped in the kernel by the rate limiter: {last['backend_stats']['pkts_dropped_tier0']}")
        print(f"    another device ({bystander}) connected during the flood: {result['succeeded']} of {result['attempts']}")


def preflight(profiles: str, model_dir: str | None, per_class: int) -> list[tuple[str, bool, str]]:
    """(check, passed, detail). Looks only; it creates no namespaces and loads no kernel program."""
    linux = sys.platform.startswith("linux")
    root = linux and os.geteuid() == 0
    checks = [("Linux, run as root", root, "ok" if root else 'run with: sudo env "PATH=$PATH" python3 ...')]
    for tool in ("ip", "bash", "openssl"):
        checks.append((f"command '{tool}'", shutil.which(tool) is not None, shutil.which(tool) or "not found"))
    for module in ("bcc", "onnxruntime"):
        found = importlib.util.find_spec(module) is not None
        checks.append((f"Python module {module}", found, "ok" if found else "not installed for this Python"))
    headers = Path("/lib/modules") / platform.release() / "build"
    checks.append(("kernel headers", headers.is_dir(), str(headers)))
    try:
        chosen = pick_flows(load_profiles(profiles), per_class)
        checks.append(("replay profiles", len(chosen) == 2 * per_class, f"{len(chosen)} of {2 * per_class} demo flows"))
    except (OSError, ValueError, KeyError) as exc:
        checks.append(("replay profiles", False, str(exc)[:200]))
    models = Path(model_dir) if model_dir else REPO / "artifacts" / "models_v1"
    try:
        manifest = json.loads((models / "manifest.json").read_text(encoding="utf-8"))
        missing = [m["onnx_int8_file"] for m in manifest["checkpoint_models"].values() if not (models / m["onnx_int8_file"]).is_file()]
        checks.append(("model files", not missing, f"missing {missing}" if missing else str(models)))
        if not missing and importlib.util.find_spec("onnxruntime") is not None:
            import onnxruntime

            try:
                for m in manifest["checkpoint_models"].values():
                    onnxruntime.InferenceSession(str(models / m["onnx_int8_file"]), providers=["CPUExecutionProvider"])
                checks.append(("models load", True, "ok"))
            except Exception as exc:  # any load error must be shown, not crash the preflight
                checks.append(("models load", False, str(exc)[:200]))
    except (OSError, ValueError, KeyError) as exc:
        checks.append(("model files", False, str(exc)[:200]))
    results = REPO / "results"
    writable = os.access(results if results.exists() else REPO, os.W_OK)
    checks.append(("results folder writable", writable, str(results)))
    return checks


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profiles", default=str(REPO / "results" / "replay" / "profiles.json"))
    ap.add_argument("--flows", type=int, default=6, help="flows per class")
    ap.add_argument("--no-flood", action="store_true")
    ap.add_argument("--model-dir", help="e.g. results/models_site from scripts/calibrate_site.py")
    ap.add_argument("--fpr", choices=["0.001", "0.01"], default="0.001", help="false-positive target: primary (0.001) or secondary (0.01)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--preflight", action="store_true", help="check that the demo can run, then exit")
    args = ap.parse_args()

    if args.preflight:
        checks = preflight(args.profiles, args.model_dir, args.flows)
        for name, passed, detail in checks:
            print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
        return 0 if all(passed for _, passed, _ in checks) else 1

    if not args.dry_run and (not sys.platform.startswith("linux") or os.geteuid() != 0):
        print('ERROR: run on Linux as root: sudo env "PATH=$PATH" python3 scripts/demo_live.py', file=sys.stderr)
        return 1
    if not Path(args.profiles).is_file():
        print(f"ERROR: {args.profiles} not found. Run scripts/export_replay_profiles.py first.", file=sys.stderr)
        return 1
    flows = pick_flows(load_profiles(args.profiles), args.flows)
    out = REPO / "results" / "demo" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out.mkdir(parents=True, exist_ok=True)
    runner = Runner(out, {}, args.dry_run)
    gaps = scheduled_seconds([sum(to_send(p)["gaps_ms"]) / 1000.0 for p in flows])
    print(f"DEMO (not the evaluation): {len(flows)} held-out flows with {MIN_PACKETS}+ packets, quickest first.")
    print(f"Chosen by replay time, not by result. Recorded gaps take about {gaps:.0f} s.")
    role = "primary" if args.fpr == "0.001" else "secondary, looser"
    print(f"Threshold: false-positive target {args.fpr} ({role}).\n")
    started = time.monotonic()
    try:
        runner.topology(out)
        extra = threshold_config(out, args.fpr)
        if args.model_dir:
            extra += ["--model-dir", str(Path(args.model_dir).resolve())]  # the last --model-dir wins
        replay(runner, out, flows, extra)
        if not args.no_flood:
            print()
            flood(runner, out)
    except (PhaseError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"ERROR: {str(exc)[:800]}", file=sys.stderr)
        return 1
    finally:
        runner.cleanup()
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid and not args.dry_run:
            subprocess.run(["chown", "-R", f"{uid}:{gid}", str(out.parent)], check=False)
    print(f"\n[*] demo finished in {time.monotonic() - started:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
