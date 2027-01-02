#!/usr/bin/env python3
"""Measure how many payload bytes get through in enforce mode. Rules: docs/PREREG_ENFORCEMENT.md.

sudo env "PATH=$PATH" python3 scripts/run_enforcement_leakage.py
python3 scripts/analyze_enforcement_leakage.py results/enforcement/<UTC_TS>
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

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from run_live_detection import REPLAY_PORT, PhaseError, Runner, git, sha256  # noqa: E402

from traffic.replay_flows import load_profiles, scheduled_seconds  # noqa: E402

PASSES = (("control", "observe", 20000), ("rep1", "enforce", 22000), ("rep2", "enforce", 24000), ("rep3", "enforce", 26000))


def open_connections(rx_log: Path) -> int:
    """Server connections that started and have not ended yet."""
    if not rx_log.exists():
        return 0
    text = rx_log.read_text(encoding="utf-8")
    return text.count('"event": "start"') - text.count('"event": "end"')


def one_pass(run: Runner, d: Path, name: str, mode: str, base: int, profiles: str, limit: int, concurrency: int = 16) -> None:
    ready, log, rx_log = d / f"{name}_server.ready", d / f"{name}_server.log", d / f"{name}_server_rx.jsonl"
    py = sys.executable
    server = run.spawn(
        run.in_ns("srv", py, "traffic/replay_flows.py", "server", "--profiles", profiles, "--port", str(REPLAY_PORT),
                  "--base-port", str(base), "--ready-file", str(ready), "--rx-log", str(rx_log), "--full-window"),
        log,
    )  # fmt: skip
    run.wait_for(ready, server, log, timeout=30)
    engine = run.engine(d, name, mode, 4500)  # longer than the client timeout plus the drain below
    run.run(
        run.in_ns("attacker", py, "traffic/replay_flows.py", "client", "--profiles", profiles, "--port", str(REPLAY_PORT),
                  "--base-port", str(base), "--out", str(d / f"{name}_client.json"), "--limit", str(limit), "--full-window",
                  "--concurrency", str(concurrency)),
        d / f"{name}_client.log",
        timeout=3500,
    )  # fmt: skip
    # a server side whose client gave up can still be sleeping through its remaining gaps (30 s cap each)
    deadline = time.monotonic() + 600
    while not run.dry and open_connections(rx_log) > 0:
        if time.monotonic() > deadline:
            raise PhaseError(f"{name}: {open_connections(rx_log)} server connections never ended")
        time.sleep(1)
    run.engine_done(engine, d, name)
    run.stop(server)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profiles", default=str(REPO / "results" / "replay" / "profiles.json"))
    ap.add_argument("--model-dir", default=str(REPO / "artifacts" / "models_v1"))
    ap.add_argument("--out", default=None)
    ap.add_argument("--limit", type=int, default=0, help="smoke check only: replay this many flows")
    ap.add_argument("--concurrency", type=int, default=16, choices=range(1, 17), metavar="1..16", help="flows replayed at once")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--estimate", action="store_true", help="print the expected replay time and exit")
    args = ap.parse_args()
    profiles = Path(args.profiles).resolve()
    if not profiles.is_file() and not args.dry_run:
        print(f"ERROR: {profiles} not found. Run scripts/export_replay_profiles.py first.", file=sys.stderr)
        return 1
    if args.estimate:
        gaps = sorted((sum(p["gaps_ms"]) / 1000.0 for p in load_profiles(str(profiles))), reverse=True)
        print(
            f"about {len(PASSES) * scheduled_seconds(gaps, args.concurrency) / 60.0:.1f} min of recorded gaps for {len(PASSES)} passes, plus setup"
        )
        return 0
    if not args.dry_run and (not sys.platform.startswith("linux") or os.geteuid() != 0):
        print('ERROR: run on Linux as root: sudo env "PATH=$PATH" python3 scripts/run_enforcement_leakage.py', file=sys.stderr)
        return 1

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = Path(args.out or REPO / "results" / "enforcement" / ts).resolve()
    out.mkdir(parents=True, exist_ok=True)
    model_dir = Path(args.model_dir).resolve()
    run = Runner(out, {"profiles": profiles, "model_dir": model_dir}, args.dry_run)
    manifest = {
        "schema": "ips_enforcement_v1",
        "timestamp_utc": ts,
        "limit": args.limit,
        "concurrency": args.concurrency,
        "git_sha": git("rev-parse", "HEAD"),
        "git_dirty_files": len([x for x in git("status", "--porcelain", "--untracked-files=no").splitlines() if x]),
        "model_dir": str(model_dir),
        "model_manifest_sha256": sha256(model_dir / "manifest.json"),
        "profiles_sha256": sha256(profiles) if profiles.is_file() else None,
        "status": "FAIL",
    }
    print(f"[*] enforcement run -> {out}")
    try:
        run.topology(out)
        for name, mode, base in PASSES:
            print(f"[*] {name} ({mode})", flush=True)
            one_pass(run, out, name, mode, base, str(profiles), args.limit, args.concurrency)
        manifest["status"] = "PASS"
    except (PhaseError, subprocess.TimeoutExpired, OSError) as exc:
        (out / "ERROR.txt").write_text(str(exc), encoding="utf-8")
        print(f"ERROR: {str(exc)[:800]}", file=sys.stderr)
    finally:
        run.cleanup()
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid and not args.dry_run:
            subprocess.run(["chown", "-R", f"{uid}:{gid}", str(out)], check=False)
    print(f"[*] {manifest['status']}. Analyse with: python3 scripts/analyze_enforcement_leakage.py {out}")
    return 0 if manifest["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
