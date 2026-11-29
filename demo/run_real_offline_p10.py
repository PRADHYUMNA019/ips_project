#!/usr/bin/env python3
"""demo/run_real_offline_p10.py — Pre-registered real-data offline experiment runner entrypoint.

Populated in Prompt 10 Phase 4 AFTER `docs/EXPERIMENT_PLAN.md` is frozen in git.
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    data_root = os.environ.get("IPS_DATA_ROOT", r"D:\ips_data")
    plan_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "docs", "EXPERIMENT_PLAN.md"))
    if not os.path.exists(plan_path):
        print(
            f"[HOLD] Pre-registered plan not frozen yet ({plan_path}). Run Phase 4.1 first (IPS_DATA_ROOT={data_root}).",
            file=sys.stderr,
        )
        return 0
    print(f"[INFO] Ready for Phase 4 real-data offline execution under {data_root}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
