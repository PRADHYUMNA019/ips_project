#!/usr/bin/env python3
"""Memory growth and start-up time of the engine on the mock backend (no kernel, no traffic).

python3 scripts/soak_engine.py --events 90000 --out results/smoke/engine_soak.json

SMOKE evidence for the user-space engine only. It says nothing about kernel map memory, CPU use
under load or the VM's timing.
"""

from __future__ import annotations

import argparse
import gc
import json
import logging
import os
import platform
import sys
import time
import tracemalloc
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.engine.engine import IPSEngine, MockBPFBackend  # noqa: E402
from ips.engine.schema import load_system_config  # noqa: E402

WARMUP = 30_000  # past the decision history (10,000) and the dedup cache (16,384)


def event(i: int) -> dict:
    ts = 1_000_000_000 + i * 1_000_000
    return {
        "ip_a": f"10.0.1.{10 + i % 4}", "port_a": 1024 + i % 60000, "ip_b": "10.0.2.10", "port_b": 1 + i % 9000, "proto": "TCP",
        "initiator_ip": f"10.0.1.{10 + i % 4}", "initiator_port": 1024 + i % 60000, "first_ts_ns": ts, "last_ts_ns": ts + 3_000_000,
        "sizes": [200, 1200, 64, 40], "dirs": [0, 1, 0, 0], "iat_ns": [1_000_000] * 3, "valid_len": 4, "checkpoint_idx": 0,
    }  # fmt: skip


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--events", type=int, default=90_000)
    ap.add_argument("--model-dir", default=str(REPO / "artifacts" / "models_v1"))
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    if args.events <= WARMUP:
        print(f"ERROR: --events must be above {WARMUP}", file=sys.stderr)
        return 1
    logging.disable(logging.WARNING)

    started = time.perf_counter()
    cfg = load_system_config()
    cfg["engine"].update({"model_dir": args.model_dir, "tier2": {"mode": "alert"}})
    engine = IPSEngine(config=cfg, backend=MockBPFBackend(early_n=16, checkpoints=[4, 8, 16]), mode_override="enforce")
    startup_s = time.perf_counter() - started
    if not engine.models_complete():
        print("ERROR: models did not load", file=sys.stderr)
        return 1

    tracemalloc.start()
    marks = []
    step = (args.events - WARMUP) // 4
    for i in range(args.events):
        engine.handle_early_flow_event(event(i), now_ns=2_000_000_000 + i * 1_000_000)
        n = i + 1
        if n >= WARMUP and (n - WARMUP) % step == 0:
            gc.collect()
            marks.append({"events": n, "python_heap_bytes": tracemalloc.get_traced_memory()[0]})
    tracemalloc.stop()

    first, last = marks[0], marks[-1]
    result = {
        "evidence": "SMOKE (mock backend, this machine only)",
        "machine": f"{platform.system()} {platform.machine()}, {os.cpu_count()} CPUs, Python {platform.python_version()}",
        "events": args.events,
        "startup_seconds": round(startup_s, 3),
        "marks": marks,
        "growth_bytes_per_event_after_warmup": round(
            (last["python_heap_bytes"] - first["python_heap_bytes"]) / (last["events"] - first["events"]), 2
        ),
        "kept": {"decisions": len(engine.decisions_log), "tier2_pairs": len(engine._tier2_pairs),
                 "tracker_pairs": len(engine.tier2_tracker.conn_times), "dedup": len(engine._seen_flow_checkpoints)},
    }  # fmt: skip
    print(json.dumps(result, indent=2))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
