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
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ips.eval.linux_pack import summarize_inline  # noqa: E402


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

    all_phases = manifest.get("phases", {})
    # Phases flagged synthetic (E7 drift replay) are not live measurements and never count towards the live pass rate.
    phases = {k: v for k, v in all_phases.items() if not v.get("synthetic")}
    synthetic_phases = sorted(k for k, v in all_phases.items() if v.get("synthetic"))
    passed = sum(1 for v in phases.values() if str(v.get("status", "")).startswith("PASS"))
    total_ph = len(phases)
    lo, hi = wilson_ci(passed, total_ph)
    inline = summarize_inline(exp_dir)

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
        "synthetic_phases_excluded": synthetic_phases,
        "inline": inline,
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
        md_lines.extend(["", "## E8 Cgroup Profiles (legacy energy probe files)", "", f"`{list(profiles.keys())}`", ""])
    if synthetic_phases:
        md_lines.extend(["", f"> Excluded from the live pass rate (SYNTHETIC, not live measurements): `{synthetic_phases}`", ""])
    md_lines.extend(_inline_markdown(inline))
    (exp_dir / "SUMMARY.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8", newline="\n")

    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8", newline="\n")
    return summary


def _fmt(v: Any, nd: int = 3) -> str:
    if v is None:
        return "n/a"
    if isinstance(v, float):
        return f"{v:.{nd}f}"
    return str(v)


def _inline_markdown(inline: dict[str, Any]) -> list[str]:
    """Render live measurements as Markdown. Every number comes from a real VM run's artifact files."""
    lines: list[str] = []
    b = inline.get("E2_benign_fleet")
    if b:
        lines += [
            "",
            "## E2 Live benign fleet (engine in ENFORCE mode)",
            "",
            f"- Evaluated flows: **{b['evaluated_flows']}** | flagged: **{b['flagged_flows']}** "
            f"(rate {_fmt(b['flagged_rate'], 4)}, 95% Wilson {b['flagged_rate_wilson_95']}) | dropped: **{b['dropped_flows']}** "
            f"(rate {_fmt(b['dropped_rate'], 4)}, 95% Wilson {b['dropped_rate_wilson_95']})",
            f"- Time-to-verdict p50/p95 (ms): {_fmt(b['time_to_verdict_ms_p50'])} / {_fmt(b['time_to_verdict_ms_p95'])} | "
            f"inference p50/p95 (ms): {_fmt(b['inference_ms_p50'])} / {_fmt(b['inference_ms_p95'])}",
            f"- Score p50 / p95 / max: {_fmt(b['score_p50'], 4)} / {_fmt(b['score_p95'], 4)} / {_fmt(b['score_max'], 4)} vs threshold p50 {_fmt(b['threshold_p50'], 4)}",
            "- Caveat: accelerated lab-emulated benign fleet (time-scale 0.02), generic XDP on veth in a VM.",
        ]
    atk = inline.get("E3_attacks")
    if atk:
        lines += [
            "",
            "## E3 Lab-emulated attack families (isolated testbed, attacker 10.0.1.4 -> 10.0.2.10)",
            "",
            "| Family | Evaluated flows | Flagged (rate, 95% Wilson) | Dropped | Payload pkts before flag (median) | TTV p50 (ms) | Score p50 / p95 / max vs threshold p50 |",
            "| --- | ---: | --- | ---: | ---: | ---: | --- |",
        ]
        for fam, s in atk.items():
            lines.append(
                f"| `{fam}` | {s['evaluated_flows']} | {s['flagged_flows']} ({_fmt(s['flagged_rate'], 3)}, {s['flagged_rate_wilson_95']}) | "
                f"{s['dropped_flows']} | {_fmt(s['payload_packets_before_flag_median'], 1)} | {_fmt(s['time_to_verdict_ms_p50'])} | "
                f"{_fmt(s['score_p50'], 4)} / {_fmt(s['score_p95'], 4)} / {_fmt(s['score_max'], 4)} vs {_fmt(s['threshold_p50'], 4)} |"
            )
        sep = inline.get("E3_separability")
        if sep:
            lines += [
                "",
                f"Separability (DIAGNOSTIC, same live run; AUROC 0.5 = indistinguishable from the {sep['benign_flows']} benign flows; never used to set thresholds):",
                "",
            ]
            for fam, v in sep.items():
                if isinstance(v, dict):
                    lines.append(f"- `{fam}`: AUROC vs benign = {_fmt(v['auroc_vs_benign'], 3)} ({v['attack_flows']} attack flows)")
        lines.append("")
        lines.append("> Only flows that reached a checkpoint (4/8/16 payload packets) are evaluated; very short flows are not counted.")
    perf = inline.get("E5_perf")
    if perf:
        lines += [
            "",
            "## E5 Throughput / RTT, XDP detached vs attached",
            "",
            f"- iperf3 receiver Mbit/s: detached {_fmt(perf['iperf3_detached_mbps'], 2)} | attached {_fmt(perf['iperf3_attached_mbps'], 2)} | "
            f"overhead {_fmt(perf['throughput_overhead_pct'], 2)} %",
            f"- ping avg RTT delta (attached - detached): {_fmt(perf['rtt_avg_delta_ms'], 4)} ms",
            f"- {perf['note']}",
        ]
    net = inline.get("E6_netem")
    if net:
        lines += [
            "",
            "## E6 Live traffic under tc netem profiles (engine in OBSERVE mode)",
            "",
            "| Profile | netem active | Evaluated flows | Flagged (rate) | TTV p50 (ms) |",
            "| --- | --- | ---: | --- | ---: |",
        ]
        for prof, s in net.items():
            lines.append(
                f"| `{prof}` | {s['netem_active']} | {s['evaluated_flows']} | {s['flagged_flows']} ({_fmt(s['flagged_rate'], 3)}) | {_fmt(s['time_to_verdict_ms_p50'])} |"
            )
    cg = inline.get("E8_cgroups")
    if cg:
        lines += [
            "",
            "## E8 Engine inside cgroup profiles",
            "",
            "| Profile | Engine started | CPU used (s) | Throttled (s) | Peak RAM (MB) | OOM kills | Engine exit rc | Flows | Inference p50/p95 (ms) |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
        ]
        for prof, s in cg.items():
            lines.append(
                f"| `{prof}` | {'NO (see ' + str(s.get('failure_evidence_file')) + ')' if s.get('engine_start_failed') else 'yes'} | {_fmt(s['cpu_usage_s'])} | {_fmt(s['throttled_s'])} | {_fmt(s['memory_peak_mb'], 2)} | {_fmt(s['oom_kill'])} | "
                f"{_fmt(s['engine_exit_rc'])} | {s['evaluated_flows']} | {_fmt(s['inference_ms_p50'])} / {_fmt(s['inference_ms_p95'])} |"
            )
    return lines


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
