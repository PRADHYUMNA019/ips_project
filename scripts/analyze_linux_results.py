#!/usr/bin/env python3
"""scripts/analyze_linux_results.py — Summarize real Linux experiment runs with Wilson CIs (Prompt 13 C3).

Reads results/linux_experiments/<ts>/manifest.json and produces:
  - <dir>/SUMMARY.md
  - paper/results_linux.json (preserving manifest `synthetic` flag so fill_numbers.py can refuse smoke dirs!)
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any


def wilson_ci(successes: int, total: int, z: float = 1.959964) -> tuple[float, float]:
    """95% Wilson score interval for a binomial proportion."""
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def analyze_dir(exp_dir: Path, out_json: Path | None = None) -> dict[str, Any]:
    manifest_path = exp_dir / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"manifest.json missing in {exp_dir}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    is_synthetic = bool(manifest.get("synthetic", False))

    equiv_runs: list[dict[str, Any]] = []
    e1_dir = exp_dir / "E1"
    if e1_dir.exists():
        for rf in sorted(e1_dir.glob("report_run*.json")):
            equiv_runs.append(json.loads(rf.read_text(encoding="utf-8")))

    phases = manifest.get("phases", {})
    passed = sum(1 for v in phases.values() if str(v.get("status", "")).startswith("PASS"))
    total_ph = len(phases)
    lo, hi = wilson_ci(passed, total_ph)

    profiles: dict[str, Any] = {}
    e8_dir = exp_dir / "E8"
    if e8_dir.exists():
        for pf in sorted(e8_dir.glob("profile_*.json")):
            profiles[pf.stem.replace("profile_", "")] = json.loads(pf.read_text(encoding="utf-8"))

    # Throughput snippet if iperf3 JSON exists
    iperf_det_mbps: float | None = None
    iperf_p = exp_dir / "E5" / "iperf3_detached.json"
    if iperf_p.exists():
        try:
            ipd = json.loads(iperf_p.read_text(encoding="utf-8"))
            iperf_det_mbps = round(float(ipd["end"]["sum_received"]["bits_per_second"]) / 1e6, 2)
        except Exception:
            iperf_det_mbps = None

    summary: dict[str, Any] = {
        "source_dir": str(exp_dir),
        "synthetic": is_synthetic,
        "git_sha": manifest.get("git_sha", "unknown"),
        "kernel": manifest.get("kernel", "unknown"),
        "xdp_mode": manifest.get("xdp_mode", "generic (veth)"),
        "mode": manifest.get("mode", "unknown"),
        "phases_passed": passed,
        "phases_total": total_ph,
        "phases_pass_wilson_95": [round(lo, 4), round(hi, 4)],
        "equiv_runs_count": len(equiv_runs),
        "iperf3_detached_mbps": iperf_det_mbps,
        "profiles": profiles,
        "paper_keys": {},
    }

    if not is_synthetic:
        pk: dict[str, str] = {}
        pk["pending_v2_status"] = (
            f"{passed}/{total_ph} phases PASS ({manifest.get('kernel', 'Linux')}, {manifest.get('xdp_mode', 'generic XDP')})"
        )
        if iperf_det_mbps is not None:
            pk["pending_inline_l_tput"] = f"{iperf_det_mbps:.2f} Mbps (detached baseline)"
        summary["paper_keys"] = pk

    md_lines = [
        f"# Linux Experiment Analysis Summary (`{exp_dir.name}`)",
        "",
        f"> **Synthetic flag:** `{is_synthetic}` | **Git SHA:** `{summary['git_sha']}` | **Kernel:** `{summary['kernel']}` | **XDP Mode:** `{summary['xdp_mode']}`",
        f"> **Phase Pass Rate:** `{passed}/{total_ph}` (95% Wilson CI: `[{lo:.3f}, {hi:.3f}]`)",
        "",
        "## Phase Status",
        "",
        "| Phase | Status | Elapsed (s) |",
        "| --- | --- | ---: |",
    ]
    for pid, pinfo in phases.items():
        md_lines.append(f"| `{pid}` | `{pinfo.get('status')}` | {pinfo.get('elapsed_s', 0)} |")
    if equiv_runs:
        md_lines.extend(["", f"## E1 Equivalence Runs Found: `{len(equiv_runs)}`", ""])
    if profiles:
        md_lines.extend(["", "## E8 Cgroup Profiles", "", f"`{list(profiles.keys())}`", ""])
    (exp_dir / "SUMMARY.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8", newline="\n")

    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8", newline="\n")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze Linux experiment pack outputs with Wilson CIs")
    parser.add_argument("exp_dir", help="Path to results/linux_experiments/<ts>/")
    parser.add_argument("--out-json", default=str(Path(__file__).resolve().parent.parent / "paper" / "results_linux.json"))
    args = parser.parse_args()
    summary = analyze_dir(Path(args.exp_dir), out_json=Path(args.out_json))
    print(f"[ANALYZED] synthetic={summary['synthetic']} | {summary['phases_passed']}/{summary['phases_total']} PASS | out={args.out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
