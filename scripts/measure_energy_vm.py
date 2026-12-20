#!/usr/bin/env python3
"""scripts/measure_energy_vm.py — Optional Linux RAPL energy hook + CPU/RSS sampler (Prompt 13 B4/C3).

Reads Intel/AMD RAPL sysfs (`/sys/class/powercap/intel-rapl:0/energy_uj`) ONLY when exposed by
the host/VM hypervisor. Most VirtualBox VMs do not expose RAPL; in that case reports
`rapl_available: false` and writes an analytical `ESTIMATE` labelled clearly.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import psutil

RAPL_PATH = Path("/sys/class/powercap/intel-rapl:0/energy_uj")
ASSUMED_TDP_W = 15.0


def measure(duration_s: float = 5.0) -> dict[str, object]:
    rapl_avail = RAPL_PATH.exists()
    e0: int | None = None
    if rapl_avail:
        try:
            e0 = int(RAPL_PATH.read_text(encoding="utf-8").strip())
        except OSError:
            rapl_avail = False

    c0 = time.process_time()
    t0 = time.perf_counter()
    psutil.cpu_percent(interval=None)
    time.sleep(max(0.1, duration_s))
    elapsed = time.perf_counter() - t0
    cpu_pct = psutil.cpu_percent(interval=None)
    rss_mb = psutil.Process().memory_info().rss / (1024 * 1024)
    cpu_s = time.process_time() - c0

    out: dict[str, object] = {
        "duration_s": round(elapsed, 3),
        "cpu_pct_system": round(cpu_pct, 2),
        "self_rss_mb": round(rss_mb, 2),
        "self_cpu_s": round(cpu_s, 4),
        "rapl_available": rapl_avail,
        "assumed_tdp_w": ASSUMED_TDP_W,
        "energy_estimate_j": round(elapsed * (cpu_pct / 100.0) * ASSUMED_TDP_W, 4),
        "energy_label": "MEASURED_RAPL" if rapl_avail else "ESTIMATE (no RAPL sysfs)",
    }
    if rapl_avail and e0 is not None:
        try:
            e1 = int(RAPL_PATH.read_text(encoding="utf-8").strip())
            if e1 >= e0:
                out["rapl_measured_j"] = round((e1 - e0) / 1e6, 6)
        except OSError:
            pass
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure CPU/RSS and optional RAPL energy")
    parser.add_argument("--duration", type=float, default=5.0)
    parser.add_argument("--out", default=None)
    args = parser.parse_args()
    res = measure(args.duration)
    txt = json.dumps(res, indent=2)
    if args.out:
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt + "\n", encoding="utf-8")
    print(txt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
